//! The Terminal pane: live OS shells (`penta-pty`) drawn as real terminal screens.
//!
//! Up to `MAX_PTY_SESSIONS` shells live in `host.pty_sessions`. Each session's PTY output runs
//! through a VT emulator (`screen::Screen`): cursor addressing, erase, scroll regions, the
//! alternate screen, colours and attributes, wide characters and a bounded scrollback. The
//! visible grid is drawn as rows of styled mono runs with the cursor on it.
//!
//! Input keeps the safety model. At the shell's prompt the operator types into a field laid
//! over the cursor, and the command line goes through the scope's lock and
//! `approval_gate::gate_command` on Enter (`submit_command`). Only once the OS says a program
//! holds the terminal's foreground (the shell does not) does every key go to it as xterm would
//! send it (`keys`); what the screen shows never decides that.
//!
//! Typeahead. Keys and pastes sent raw to a program that is not reading (`sleep 3`) wait in the
//! tty's input queue, and the shell would read them as commands the gate never saw once the
//! program ends. Three layers close that:
//!
//! - zsh and bash (3.2 and later) start with Penta's hooks, installed under `~/.penta`, never in
//!   a workspace. Before each prompt the hook asks, with a per-session secret, for the tty's
//!   input to be flushed (`tcflush`) and reads and drops lines until the answer carrying the
//!   same secret. A request without the secret is ignored.
//! - The reader flushes the tty's input queue when the shell regains the foreground.
//! - For a shell without the hook (`sh`, fish, nu, anything else) raw keys and pastes are not
//!   sent while the foreground job's tty is in line mode (`sleep`, `cat`, a password prompt);
//!   the operator is told once. Programs that read keys one by one (vi, less, a REPL) still get
//!   theirs.
//!
//! Still getting through: input the hooked shell's hook did not see because the hook gave up
//! after a second of silence, and any shell inside this one (ssh, `su`, `docker exec`), whose
//! own prompt Penta's check never covered.
//!
//! Each session has a writer thread fed by a bounded queue, so a program that does not read its
//! input blocks only that thread, and an output reader that hands the screen one bounded batch
//! per UI turn and waits until the UI took it, so a flood holds the program back rather than
//! piling up in memory.

mod keys;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;
mod screen;

pub(crate) use self::screen::SCROLLBACK_ROWS;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use penta_core::{Actor, EventKind, WorkspaceStore};
use penta_policy::{PolicyDecision, ScopePolicy, evaluate_shell_command_with_policy};
use penta_pty::{PtyConfig, PtyIo, PtyOutput, PtySession, validate_command_for_review};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use weft::kit::{Banner, Tone};
use weft::{
    Act, Align, Builtin, Color, ColorExt, ContextEvent, CopySep, Cx, DragEvent, DragPhase, El,
    Family, KeyEvent, Mods, Point, Proxy, Role, Scheme, ScrollState, Theme, WheelEvent, col, list,
    rich, row, span,
};

use self::keys::{Button, Pointer, PointerKind, mouse_bytes, paste_bytes, raw_key_bytes};
use self::screen::{Ink, Line, Run, Screen, line_text};
use crate::App;
use crate::backend::approval_gate;
use crate::host::Host;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll, Kind, Tokens, space, text as role};

/// Maximum concurrent live PTY sessions per workspace.
pub const MAX_PTY_SESSIONS: usize = 16;
/// Hard cap for a single write to a PTY stdin handle.
const MAX_PTY_WRITE_BYTES: usize = 64 * 1024;
/// The grid a shell is started with, before its screen has been laid out.
const INITIAL_PTY_GRID: (u16, u16) = (120, 36);
/// The smallest grid a PTY accepts (`PtyConfig` clamps spawns to the same floor).
const MIN_PTY_GRID: (u16, u16) = (20, 6);
/// Commands kept for Arrow Up at the prompt.
const MAX_COMMAND_HISTORY: usize = 200;
/// The smallest the terminal's text gets, px.
const MIN_TEXT: f32 = 6.0;
/// Said once per shell without the prompt hook that holds back input for a line-mode program.
const HELD_BACK: &str = "This shell has no Penta prompt hook, so input typed while a line-mode program runs is held back: the shell would run it as a command afterwards without Penta's check. Programs that read keys one by one (vi, less) still get theirs.";
/// The longest command kept for Arrow Up.
const MAX_HISTORY_ENTRY_BYTES: usize = 4 * 1024;
/// Writes waiting for a session's writer thread. A program that leaves this many unread is
/// not reading its input: further keys are refused, further answers and pointer reports dropped.
const INPUT_QUEUE: usize = 64;
/// While output flows, the reader asks the OS for the foreground program's name at most this
/// often (whether the shell holds the foreground it asks with every batch: that is one call).
const NAME_EVERY: Duration = Duration::from_millis(250);
/// Output quiet for this long: the reader asks who holds the terminal once more, so the
/// prompt's state is fresh even when nothing more is printed.
const QUIET: Duration = Duration::from_millis(100);
/// How often the reader asks while nothing is printed (a program that took the terminal
/// without a word).
const IDLE_LOOK: Duration = Duration::from_millis(500);
/// Wheel reports at most per wheel event.
const MAX_WHEEL_REPORTS: f32 = 32.0;
/// Session ids are unique across workspaces, so a reader of a closed workspace's shell cannot
/// reach a session of the next one.
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// Validate session count against `MAX_PTY_SESSIONS`.
pub fn validate_session_capacity(current: usize) -> Result<(), String> {
    if current >= MAX_PTY_SESSIONS {
        return Err(format!(
            "Maximum concurrent PTY sessions ({MAX_PTY_SESSIONS}) reached; close an existing shell first."
        ));
    }
    Ok(())
}

/// Validate a raw write payload size against `MAX_PTY_WRITE_BYTES`.
pub fn validate_write_size(len: usize) -> Result<(), String> {
    if len > MAX_PTY_WRITE_BYTES {
        return Err(format!(
            "Terminal write ({len} bytes) exceeds maximum allowed size ({MAX_PTY_WRITE_BYTES} bytes)."
        ));
    }
    Ok(())
}

/// The PTY grid (columns, rows) that fills a screen view of `view_w` x `view_h` px, given the
/// mono cell (`cell_w` x `line_h`) and the view's padding on each side.
fn pty_grid(
    view_w: f32,
    view_h: f32,
    cell_w: f32,
    line_h: f32,
    pad_x: f32,
    pad_y: f32,
) -> (u16, u16) {
    // `as` saturates: a negative room gives 0 and an infinite one `u16::MAX`; NaN gives 0.
    let fit = |room: f32, cell: f32, floor: u16| ((room / cell).floor() as u16).max(floor);
    (
        fit(view_w - 2.0 * pad_x, cell_w, MIN_PTY_GRID.0),
        fit(view_h - 2.0 * pad_y, line_h, MIN_PTY_GRID.1),
    )
}

// ---- Pane state --------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PendingCommand {
    session_id: String,
    command: String,
    reason: String,
    /// `true` when approving runs the command, `false` when it only fills the command line.
    execute: bool,
}

/// Where a session's shell is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Life {
    /// The PTY is being opened.
    Starting,
    Running,
    /// The shell ended; its last screen stays.
    Exited,
    /// The shell could not be started, and why.
    Failed(String),
}

/// The command line the operator types at the shell's prompt, and the commands sent before.
#[derive(Debug, Default)]
struct CommandLine {
    input: String,
    history: Vec<String>,
    /// The history entry Arrow Up / Down shows, `None` while editing a new line.
    recall: Option<usize>,
}

impl CommandLine {
    /// Takes the line to run, keeping it in the history.
    fn submit(&mut self) -> Option<String> {
        let cmd = std::mem::take(&mut self.input);
        self.recall = None;
        if cmd.trim().is_empty() {
            return None;
        }
        if self.history.last() != Some(&cmd) && cmd.len() <= MAX_HISTORY_ENTRY_BYTES {
            if self.history.len() == MAX_COMMAND_HISTORY {
                self.history.remove(0);
            }
            self.history.push(cmd.clone());
        }
        Some(cmd)
    }

    fn prev(&mut self) {
        let Some(last) = self.history.len().checked_sub(1) else {
            return;
        };
        let at = self.recall.map_or(last, |i| i.saturating_sub(1));
        self.recall = Some(at);
        self.input.clone_from(&self.history[at]);
    }

    fn next(&mut self) {
        match self.recall {
            Some(i) if i + 1 < self.history.len() => {
                self.recall = Some(i + 1);
                self.input.clone_from(&self.history[i + 1]);
            }
            Some(_) => {
                self.recall = None;
                self.input.clear();
            }
            None => {}
        }
    }
}

pub struct TerminalTab {
    pub id: String,
    pub title: String,
    pub working_dir: String,
    pub proxy_url: Option<String>,
    screen: Screen,
    life: Life,
    command: CommandLine,
    pub foreground_process: Option<String>,
    /// Whether the shell holds the terminal's foreground, as the OS last said; `None` before
    /// it first said, after the shell ended, and where it cannot say. Keys go raw only on
    /// `Some(false)`.
    pub shell_in_foreground: Option<bool>,
    /// The (columns, rows) the PTY was last told it has.
    pty_grid: (u16, u16),
    /// The running session's terminal, once it opened.
    pty: Option<Pty>,
    mouse: MouseState,
}

/// A running session's terminal: the queue its writer thread writes from, in order, and the
/// handle it is resized with.
struct Pty {
    io: PtyIo,
    input: mpsc::Sender<(Input, Vec<u8>)>,
}

/// What goes to a session's input, which decides what happens when its program does not read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    /// The operator's keys and pastes: refused with a word to the operator.
    Keys,
    /// A gated line for the shell, never for a running foreground job.
    Command,
    /// Keystrokes and pastes intended for the foreground job, never for the shell.
    Raw,
    /// The terminal's own answers and pointer reports: dropped without a word.
    Reports,
}

/// The pointer over a program that asked for mouse reports.
#[derive(Default)]
struct MouseState {
    /// The button held since a press was reported.
    held: Option<Button>,
    /// The cell last reported or hovered: motion is reported once per cell, and a secondary
    /// click (which has no point of its own in the element) lands there.
    last: Option<(u16, u16)>,
    /// Wheel travel not yet reported, in px: one report per line of travel.
    wheel: f32,
}

impl TerminalTab {
    fn new(
        id: String,
        title: String,
        working_dir: String,
        proxy_url: Option<String>,
        scrollback: usize,
    ) -> Self {
        Self {
            id,
            title,
            working_dir,
            proxy_url,
            screen: Screen::new(INITIAL_PTY_GRID.0, INITIAL_PTY_GRID.1, scrollback),
            life: Life::Starting,
            command: CommandLine::default(),
            foreground_process: None,
            shell_in_foreground: None,
            pty_grid: INITIAL_PTY_GRID,
            pty: None,
            mouse: MouseState::default(),
        }
    }

    /// The screen cell under `at`, a point in the rows' box (scrollback rows above the screen
    /// count to its first row), kept inside the grid.
    fn cell_at(&self, at: Point, cell_w: f32, line_h: f32) -> (u16, u16) {
        let (cols, rows) = self.screen.size();
        let line = (at.y / line_h).floor() - self.screen.history_len() as f32;
        let row = line.clamp(0.0, f32::from(rows.saturating_sub(1))) as u16;
        let col = (at.x / cell_w)
            .floor()
            .clamp(0.0, f32::from(cols.saturating_sub(1))) as u16;
        (row, col)
    }

    /// The bytes that tell the program of `kind` at `cell`, or `None` when it did not ask for
    /// this kind (or for motion, the pointer is still in the cell it last reported).
    fn pointer_report(
        &mut self,
        kind: PointerKind,
        cell: (u16, u16),
        mods: Mods,
    ) -> Option<Vec<u8>> {
        let moved = self.mouse.last != Some(cell);
        self.mouse.last = Some(cell);
        match kind {
            PointerKind::Press(b) => self.mouse.held = Some(b),
            PointerKind::Release(_) => self.mouse.held = None,
            PointerKind::Motion(_) if !moved => return None,
            _ => {}
        }
        let (mode, encoding) = self.screen.mouse();
        let p = Pointer {
            kind,
            row: cell.0,
            col: cell.1,
            mods,
        };
        mouse_bytes(p, mode, encoding)
    }

    /// Wheel travel `dy` (px, positive when the content would move down): one report per line
    /// of travel, up or down, at most `MAX_WHEEL_REPORTS` per event. A travel that is not a
    /// number is ignored.
    fn wheel_reports(&mut self, dy: f32, cell: (u16, u16), mods: Mods, line_h: f32) -> Vec<u8> {
        if !dy.is_finite() {
            return Vec::new();
        }
        let most = MAX_WHEEL_REPORTS * line_h;
        self.mouse.wheel = (self.mouse.wheel + dy).clamp(-most, most);
        let mut out = Vec::new();
        while self.mouse.wheel.abs() >= line_h {
            let up = self.mouse.wheel > 0.0;
            self.mouse.wheel -= line_h.copysign(self.mouse.wheel);
            if let Some(b) = self.pointer_report(PointerKind::Wheel { up }, cell, mods) {
                out.extend(b);
            }
        }
        out
    }

    /// The PTY's output: everything the shell and its programs print goes through here.
    /// Returns the answers to the questions in it, for the PTY.
    fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.screen.feed(bytes)
    }

    /// A batch of the reader's: who holds the terminal now, then the output. Returns the
    /// answers to send: only while a program holds the terminal (at the prompt nobody asked,
    /// and an answer would land on the shell's command line).
    fn take_output(&mut self, out: Output) -> Vec<u8> {
        if let Some(name) = out.program {
            self.foreground_process = name;
        }
        self.shell_in_foreground = out.shell_in_foreground;
        let replies = self.feed(&out.bytes);
        if self.shell_in_foreground == Some(true) {
            // The shell has the terminal again: what a program set up for itself and left on
            // (it crashed, or it was `cat` of a file that turned them on) is taken back.
            self.screen.end_program_modes();
        }
        if raw_mode(self) { replies } else { Vec::new() }
    }

    /// Gives the screen `grid` and records it as the PTY's. False when nothing changed (the
    /// same grid, or no running shell).
    fn request_resize(&mut self, grid: (u16, u16)) -> bool {
        if self.life != Life::Running || self.pty_grid == grid {
            return false;
        }
        self.screen.resize(grid.0, grid.1);
        self.pty_grid = grid;
        true
    }
}

/// One batch of a session's output and who holds its terminal, as the reader saw it after
/// reading the batch.
#[derive(Debug, Default)]
struct Output {
    bytes: Vec<u8>,
    shell_in_foreground: Option<bool>,
    /// The foreground program's name, when the reader asked for it with this batch.
    program: Option<Option<String>>,
}

/// Who holds a session's terminal, as its output reader asks.
trait Foreground: Send + 'static {
    fn shell_in_foreground(&self) -> Option<bool>;
    fn program(&self) -> Option<String>;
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

    fn discard_pending_input(&self) {
        PtyIo::discard_pending_input(self);
    }
}

#[derive(Default)]
pub struct State {
    tabs: Vec<TerminalTab>,
    active_idx: usize,
    /// The number of the last shell's title in this workspace (`Shell 3`).
    next_shell_num: usize,
    pending_approval: Option<PendingCommand>,
    blocked_banner: Option<String>,
}

impl State {
    fn active_tab(&self) -> Option<&TerminalTab> {
        self.tabs.get(self.active_idx)
    }

    fn active_tab_mut(&mut self) -> Option<&mut TerminalTab> {
        self.tabs.get_mut(self.active_idx)
    }

    fn tab_by_id(&self, id: &str) -> Option<&TerminalTab> {
        self.tabs.iter().find(|t| t.id == id)
    }

    fn tab_by_id_mut(&mut self, id: &str) -> Option<&mut TerminalTab> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }
}

// ---- Lifecycle & public cross-pane API ---------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.terminal.tabs.is_empty() && app.host.is_some() {
        spawn_new_shell(app);
    }
}

/// Puts a command on the active shell's command line for the operator to read and run (never
/// run here): Tools, Workflows and Guides call this.
///
/// The command must be one line without control characters (`validate_command_for_review`)
/// and pass `approval_gate::gate_command`; Enter sends it through the gate again.
pub fn paste_command(app: &mut App, _act: &mut Act, cmd: &str) {
    let safe_cmd = match validate_command_for_review(cmd) {
        Ok(valid) => valid.trim().to_string(),
        Err(err) => {
            let msg = format!("Refused unsafe command paste: {err}");
            app.terminal.blocked_banner = Some(msg.clone());
            app.toast(Tone::Danger, msg);
            return;
        }
    };
    if safe_cmd.is_empty() {
        app.toast(Tone::Warning, "Command is empty.");
        return;
    }

    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "No workspace open.");
        return;
    };

    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let decision = decide_command(&host.store, &scope, &safe_cmd, "operator");
            (host, safe_cmd, decision)
        },
        |app, act, (host, safe_cmd, decision)| paste_decided(app, act, &host, safe_cmd, decision),
    );
}

/// The rest of [`paste_command`] once the policy has decided on `safe_cmd`.
fn paste_decided(
    app: &mut App,
    act: &mut Act,
    host: &Host,
    safe_cmd: String,
    decision: PolicyDecision,
) {
    if let PolicyDecision::Deny { reason } = &decision {
        let msg = format!("Blocked by policy: {reason}");
        app.terminal.blocked_banner = Some(msg.clone());
        app.terminal.pending_approval = None;
        app.toast(Tone::Danger, msg);
        return;
    }

    app.open_pane(act, Pane::Terminal);
    let sid = ensure_active_tab(app);
    if let Some(tab) = app.terminal.tab_by_id_mut(&sid) {
        tab.command.input.clone_from(&safe_cmd);
    }
    app.terminal.blocked_banner = None;
    // The activity feed and the Mentor Lens hear that a suggested command is waiting to be read.
    host.bus().publish_with_payload(
        Actor::Agent,
        EventKind::MentorExplanationReady,
        format!("Pasted command for review: {safe_cmd}"),
        serde_json::json!({ "command": safe_cmd, "auto_executed": false }),
    );
    match decision {
        PolicyDecision::RequireApproval { reason } => {
            app.terminal.pending_approval = Some(PendingCommand {
                session_id: sid,
                command: safe_cmd,
                reason,
                execute: false,
            });
            app.toast(Tone::Warning, "This command needs your approval.");
        }
        _ => {
            app.terminal.pending_approval = None;
            app.toast(
                Tone::Neutral,
                "The command is on the Terminal's command line. Read it, then press Return to run it.",
            );
        }
    }
    act.focus(INPUT_KEY);
}

fn ensure_active_tab(app: &mut App) -> String {
    if let Some(tab) = app.terminal.active_tab() {
        return tab.id.clone();
    }
    spawn_new_shell(app)
}

fn spawn_new_shell(app: &mut App) -> String {
    if let Err(err) = validate_session_capacity(app.terminal.tabs.len()) {
        app.toast(Tone::Warning, err);
        return app
            .terminal
            .active_tab()
            .map(|t| t.id.clone())
            .unwrap_or_default();
    }
    let (Some(host), Some(ui)) = (app.host.clone(), app.ui.clone()) else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return String::new();
    };
    app.terminal.next_shell_num += 1;
    let num = app.terminal.next_shell_num;
    let sid = format!("pty-{}", NEXT_SESSION.fetch_add(1, Ordering::Relaxed));
    let title = format!("Shell {num}");
    let wd = host.folder.display().to_string();
    let proxy_url = app.proxy_addr.as_ref().map(|a| format!("http://{a}"));

    // Settings › Terminal › Scrollback, for this terminal from its first line.
    let scrollback = crate::panes::settings::terminal_scrollback(&host.store);
    app.terminal.tabs.push(TerminalTab::new(
        sid.clone(),
        title,
        wd,
        proxy_url,
        scrollback,
    ));
    app.terminal.active_idx = app.terminal.tabs.len().saturating_sub(1);

    let sid_done = sid.clone();
    let launching = Arc::clone(&host);
    let host_done = Arc::downgrade(&host);
    let start = async move {
        let (cols, rows) = INITIAL_PTY_GRID;
        let result =
            spawn_pty_session_on_host(launching, sid_done.clone(), cols, rows, ui.clone()).await;
        // Unlike App::spawn, run this completion even after a workspace switch: it owns cleanup.
        ui.send(move |app, _| {
            if let Some(host) = host_done.upgrade() {
                spawned(app, &host, &sid_done, result);
            }
        });
    };
    if app.headless() {
        host.runtime().block_on(start);
    } else {
        host.runtime().spawn(start);
    }
    sid
}

/// The shell of session `sid` opened on `host`, or could not. When its tab is gone (closed while
/// it started, or the workspace changed), the session is ended rather than left running.
fn spawned(app: &mut App, host: &Arc<Host>, sid: &str, res: Result<Started, String>) {
    let Some(tab) = app.terminal.tab_by_id_mut(sid) else {
        if res.is_ok() {
            let sessions = Arc::clone(&host.pty_sessions);
            let sid = sid.to_string();
            host.runtime().spawn(async move {
                sessions.lock().await.remove(&sid);
            });
        }
        return;
    };
    match res {
        Ok(started) => {
            tab.proxy_url = started.proxy_url;
            // A shell that ended at once has already said so.
            if tab.life == Life::Starting {
                tab.pty = Some(started.pty);
                tab.life = Life::Running;
            }
        }
        Err(err) => {
            tab.life = Life::Failed(err.clone());
            let title = tab.title.clone();
            app.toast(Tone::Danger, format!("{title} did not start: {err}"));
        }
    }
}

/// A session that opened: the proxy its shell was given, and its terminal.
struct Started {
    proxy_url: Option<String>,
    pty: Pty,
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
async fn spawn_pty_session_on_host(
    host: Arc<Host>,
    sid: String,
    cols: u16,
    rows: u16,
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
    cfg.cols = cols.max(MIN_PTY_GRID.0);
    cfg.rows = rows.max(MIN_PTY_GRID.1);
    // Settings › Terminal › Shell.
    crate::panes::settings::terminal_launch(&host.store, &mut cfg)?;
    // The shell's hooks (zsh and bash) throw away input typed while a program ran before each
    // prompt; without them the shell could run it unchecked. A shell that cannot get them does
    // not start: see the module's account of what still gets through.
    cfg.integration_dir = Some(
        penta_pty::install_shell_integration(&integration_root()?)
            .map_err(|e| format!("Could not set up the shell's hooks: {e}"))?,
    );

    let (session, rx) = PtySession::spawn(&cfg, host.bus.clone()).map_err(|e| e.to_string())?;
    let io = session.io().clone();
    {
        let mut sessions = host.pty_sessions.lock().await;
        validate_session_capacity(sessions.len())?;
        sessions.insert(sid.clone(), session);
    }

    // Writes go through one thread per session, in order. A program that does not read blocks
    // this thread alone; the thread ends with the shell (a write fails) or its tab (the queue
    // closes).
    let (input, mut queue) = mpsc::channel::<(Input, Vec<u8>)>(INPUT_QUEUE);
    let writer = io.clone();
    let writer_ui = ui.clone();
    let writer_sid = sid.clone();
    std::thread::spawn(move || {
        // One word per run of refused input, not one per queued write.
        let mut told = false;
        let mut told_held = false;
        while let Some((kind, bytes)) = queue.blocking_recv() {
            // A shell without the prompt hook cannot drop what a line-mode program leaves
            // unread, so keys for such a program are held back: they would run as commands.
            if matches!(kind, Input::Raw | Input::Reports)
                && !writer.has_prompt_hook()
                && writer.foreground_in_line_mode() == Some(true)
            {
                // The interrupt key still works: the job gets the signal the terminal would
                // have raised. (Ctrl+Z and Ctrl+\ are held back with the rest.)
                if kind == Input::Raw && bytes.contains(&3) {
                    writer.interrupt_foreground();
                }
                if kind == Input::Raw && !std::mem::replace(&mut told_held, true) {
                    let sid = writer_sid.clone();
                    writer_ui.send(move |app: &mut App, _| {
                        if app.terminal.tab_by_id(&sid).is_some() {
                            app.toast(Tone::Warning, HELD_BACK);
                        }
                    });
                }
                continue;
            }
            let intended_recipient = match kind {
                Input::Keys => true,
                Input::Command => writer.shell_in_foreground() != Some(false),
                Input::Raw | Input::Reports => writer.shell_in_foreground() == Some(false),
            };
            let (problem, failed) = if intended_recipient {
                match writer.write_input(&bytes) {
                    Ok(()) => {
                        told = false;
                        continue;
                    }
                    Err(err) => (err.to_string(), true),
                }
            } else {
                (
                    "the foreground changed before the input could be sent".into(),
                    false,
                )
            };
            if kind != Input::Reports && !std::mem::replace(&mut told, true) {
                let sid = writer_sid.clone();
                writer_ui.send(move |app: &mut App, _| {
                    if app.terminal.tab_by_id(&sid).is_some() {
                        app.toast(Tone::Danger, format!("Terminal write failed: {problem}"));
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

/// Hands session `sid`'s output to the UI: everything since the last batch (the PTY holds at most
/// `MAX_PENDING_OUTPUT` unread), with who holds the terminal after it, and waits until the UI took
/// the batch before reading on. So while the UI is busy the program waits on its writes instead
/// of the output piling up. Once the output goes quiet it asks who
/// holds the terminal again, and every `IDLE_LOOK` after, telling the UI when that changed.
async fn read_output(mut rx: PtyOutput, fg: impl Foreground, ui: Proxy<App>, sid: String) {
    let mut told: Option<Option<bool>> = None;
    let mut named: Option<Instant> = None;
    let mut printed = false;
    loop {
        let wait = if printed { QUIET } else { IDLE_LOOK };
        let bytes = match tokio::time::timeout(wait, rx.recv()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => break,
            Err(_) => Vec::new(),
        };
        let shell_in_foreground = fg.shell_in_foreground();
        if shell_in_foreground == Some(true) && told.is_some_and(|was| was != Some(true)) {
            // A program just gave the terminal back: what was typed or pasted for it and not
            // read (typeahead) must not become the shell's next command.
            fg.discard_pending_input();
        }
        let quiet = bytes.is_empty();
        if quiet && !printed && told == Some(shell_in_foreground) {
            continue;
        }
        printed = !quiet;
        let program = (quiet || named.is_none_or(|at| at.elapsed() >= NAME_EVERY)).then(|| {
            named = Some(Instant::now());
            fg.program()
        });
        told = Some(shell_in_foreground);
        let out = Output {
            bytes,
            shell_in_foreground,
            program,
        };
        let (took, taken) = oneshot::channel();
        let sid_ui = sid.clone();
        ui.send(move |app: &mut App, _| {
            let Some(tab) = app.terminal.tab_by_id_mut(&sid_ui) else {
                return;
            };
            let replies = tab.take_output(out);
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
        }
    });
}

/// Why the command line `cmd` cannot go to the shell, before any policy reads it: a character
/// the shell's line editor would act on after the policy read the line (Delete, Ctrl+U, Escape,
/// a newline), or more than one write takes. A tab is the shell's completion key, so it is
/// refused too, with its own word.
fn refuse_line(cmd: &str) -> Option<String> {
    if cmd.contains('\t') {
        return Some(
            "Tabs are not accepted on the command line: the shell would complete the word \
             instead of typing a tab. Use spaces."
                .to_string(),
        );
    }
    if cmd
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Some(
            "The command has a control character in it (such as Delete, Ctrl+U, Escape or a \
             line break), which the shell would act on after the check. Type it again without one."
                .to_string(),
        );
    }
    validate_write_size(cmd.len() + 1).err()
}

/// The stricter of two decisions: deny, then approval, then allow.
fn stricter(a: PolicyDecision, b: PolicyDecision) -> PolicyDecision {
    match (&a, &b) {
        (PolicyDecision::Deny { .. }, _) => a,
        (_, PolicyDecision::Deny { .. }) => b,
        (PolicyDecision::RequireApproval { .. }, _) => a,
        (_, PolicyDecision::RequireApproval { .. }) => b,
        _ => a,
    }
}

/// The decision on the command line `cmd`: the scope's passive-only lock (as agents' commands
/// get it) and the saved rules with the built-in policy (`approval_gate::decide_command`), the
/// stricter of the two, so the lock is never loosened by a saved allow rule. The decision lands
/// in the command audit.
fn decide_command(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    cmd: &str,
    actor: &str,
) -> PolicyDecision {
    let gate = approval_gate::decide_command(store, cmd);
    let decision = if scope.passive_only_lock() {
        stricter(evaluate_shell_command_with_policy(cmd, scope), gate)
    } else {
        gate
    };
    approval_gate::audit(store, cmd.to_string(), Some(&decision), actor);
    decision
}

/// Shows why a command did not go to the shell, over the console and as a toast.
fn refuse(app: &mut App, msg: String) {
    app.terminal.blocked_banner = Some(msg.clone());
    app.terminal.pending_approval = None;
    app.toast(Tone::Danger, msg);
}

fn submit_command(app: &mut App, cmd: String) {
    if let Some(why) = refuse_line(&cmd) {
        refuse(app, why);
        return;
    }
    let trimmed = cmd.trim().to_string();
    if trimmed.is_empty() {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    let Some(sid) = app.terminal.active_tab().map(|t| t.id.clone()) else {
        app.toast(Tone::Warning, "No active shell session.");
        return;
    };
    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let decision = decide_command(&host.store, &scope, &trimmed, "operator");
            (decision, trimmed)
        },
        move |app, _, (decision, trimmed)| match decision {
            PolicyDecision::Deny { reason } => refuse(app, format!("Blocked by policy: {reason}")),
            PolicyDecision::RequireApproval { reason } => {
                app.terminal.blocked_banner = None;
                app.terminal.pending_approval = Some(PendingCommand {
                    session_id: sid,
                    command: trimmed,
                    reason,
                    execute: true,
                });
            }
            PolicyDecision::Allow => {
                app.terminal.blocked_banner = None;
                app.terminal.pending_approval = None;
                let mut payload = trimmed.into_bytes();
                payload.push(b'\n');
                write_bytes_to_pty(app, &sid, payload, Input::Command);
            }
        },
    );
}

fn approve_pending_command(app: &mut App) {
    let Some(pending) = app.terminal.pending_approval.take() else {
        return;
    };
    if let Some(why) = refuse_line(&pending.command) {
        refuse(app, why);
        return;
    }
    if pending.execute {
        // The command is for the shell: while a program holds the terminal it would get it.
        let tab = app.terminal.tab_by_id(&pending.session_id);
        if tab.is_none_or(|t| t.life != Life::Running || t.shell_in_foreground != Some(true)) {
            let title = tab.map_or_else(|| "The shell".to_string(), |t| t.title.clone());
            app.terminal.pending_approval = Some(pending);
            app.toast(
                Tone::Warning,
                format!("{title} is not at its prompt. Run the command once the prompt is back."),
            );
            return;
        }
    }
    if let Some(host) = &app.host {
        approval_gate::audit(
            &host.store,
            pending.command.clone(),
            Some(&PolicyDecision::Allow),
            "operator_approved",
        );
    }
    if pending.execute {
        let mut payload = pending.command.into_bytes();
        payload.push(b'\n');
        write_bytes_to_pty(app, &pending.session_id, payload, Input::Command);
    } else if let Some(tab) = app.terminal.tab_by_id_mut(&pending.session_id) {
        tab.command.input = pending.command;
    }
}

/// Queues `bytes` for session `sid`'s writer thread, after what was queued before. When the
/// program leaves `INPUT_QUEUE` writes unread, keys are refused with a word and reports dropped.
fn write_bytes_to_pty(app: &mut App, sid: &str, bytes: Vec<u8>, kind: Input) {
    if let Err(err) = validate_write_size(bytes.len()) {
        app.toast(Tone::Danger, err);
        return;
    }
    let Some(tab) = app.terminal.tab_by_id(sid) else {
        return;
    };
    let interrupts = kind != Input::Command && bytes.contains(&3);
    let sent = match &tab.pty {
        Some(pty) => pty.input.try_send((kind, bytes)),
        None => Err(TrySendError::Closed((kind, bytes))),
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
            format!(
                "{} was interrupted; it was not reading its input.",
                tab.title
            )
        }
        Err(TrySendError::Full(_)) => format!(
            "{}: the program is not reading its input, so these keys were not sent.",
            tab.title
        ),
        Err(TrySendError::Closed(_)) => format!("{} is not running.", tab.title),
    };
    app.toast(Tone::Danger, msg);
}

/// Give the screen behind `sid` the grid its view now shows, and tell its PTY, when it changed.
/// The PTY is told first: the screen takes the grid only once the PTY has it.
fn resize_pty(app: &mut App, sid: &str, grid: (u16, u16)) {
    let Some(tab) = app.terminal.tab_by_id_mut(sid) else {
        return;
    };
    if tab.life != Life::Running || tab.pty_grid == grid {
        return;
    }
    let Some(pty) = &tab.pty else {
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

fn close_tab(app: &mut App, idx: usize) {
    if idx >= app.terminal.tabs.len() {
        return;
    }
    let removed = app.terminal.tabs.remove(idx);
    if app.terminal.active_idx >= app.terminal.tabs.len() {
        app.terminal.active_idx = app.terminal.tabs.len().saturating_sub(1);
    }
    if app
        .terminal
        .pending_approval
        .as_ref()
        .is_some_and(|p| p.session_id == removed.id)
    {
        app.terminal.pending_approval = None;
    }
    if let Some(host) = app.host.clone() {
        let sid = removed.id;
        app.spawn(
            async move {
                host.pty_sessions.lock().await.remove(&sid);
            },
            |_, _, ()| {},
        );
    }
}

/// Clears the active session's scrollback. At the prompt it also takes back any screen mode a
/// program left on and asks the shell to clear its screen (Ctrl+L), so its prompt is drawn again
/// at the top.
fn clear_active_tab(app: &mut App) {
    let Some(tab) = app.terminal.active_tab_mut() else {
        return;
    };
    let at_prompt = tab.life == Life::Running && !raw_mode(tab);
    if at_prompt {
        tab.screen.end_program_modes();
    }
    tab.screen.clear_history();
    let sid = tab.id.clone();
    if at_prompt {
        write_bytes_to_pty(app, &sid, vec![0x0c], Input::Keys);
    }
}

/// Ends the session at `idx` and starts a fresh shell in its place, as its sub-tab.
fn restart_tab(app: &mut App, idx: usize) {
    if idx >= app.terminal.tabs.len() {
        return;
    }
    close_tab(app, idx);
    spawn_new_shell(app);
    let last = app.terminal.tabs.len().saturating_sub(1);
    if idx < last {
        let tab = app.terminal.tabs.remove(last);
        app.terminal.tabs.insert(idx, tab);
    }
    app.terminal.active_idx = idx.min(last);
}

/// Whether a program holds the terminal, so keys go to it raw: only when the OS says the shell
/// is not in the foreground. What a program printed (the alternate screen, mouse modes) never
/// decides it, and neither does not knowing.
fn raw_mode(tab: &TerminalTab) -> bool {
    tab.life == Life::Running && tab.shell_in_foreground == Some(false)
}

// ---- View --------------------------------------------------------------------------------

/// The key of the field the operator types into.
const INPUT_KEY: &str = "terminal-console:input:input";

/// The header's sub-tabs (`panes::subtabs`): one per shell session, when there is more than
/// one.
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    let tabs = &app.terminal.tabs;
    if tabs.len() < 2 {
        return Vec::new();
    }
    tabs.iter()
        .enumerate()
        .map(|(i, tab)| super::SubTab {
            key: format!("terminal-session:{i}"),
            label: match tab.life {
                Life::Exited | Life::Failed(_) => format!("{} (exited)", tab.title),
                Life::Starting | Life::Running => tab.title.clone(),
            },
            count: None,
            active: i == app.terminal.active_idx,
        })
        .collect()
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    if index < app.terminal.tabs.len() {
        app.terminal.active_idx = index;
    }
}

/// The island header's actions (`panes::header_actions`): New session, Clear and Close.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.terminal;
    let can_add = st.tabs.len() < MAX_PTY_SESSIONS && app.host.is_some();
    let active = st.active_tab();
    let has_tab = active.is_some();
    // At the prompt Clear works whatever a program left on the screen; while a program holds
    // a full screen there is no scrollback to clear.
    let can_clear = active.is_some_and(|t| !(raw_mode(t) && t.screen.alternate()));
    let active_idx = st.active_idx;
    vec![
        ui::chrome_button("terminal-new-shell", "New session", Builtin::Plus)
            .disabled(!can_add)
            .on_press(|app: &mut App, _| {
                spawn_new_shell(app);
            })
            .build(cx)
            .tooltip("New session"),
        ui::chrome_button("terminal-clear", "Clear", Builtin::CircleMinus)
            .disabled(!can_clear)
            .on_press(|app: &mut App, _| clear_active_tab(app))
            .build(cx)
            .tooltip("Clear the screen and its scrollback"),
        ui::chrome_button("terminal-close-tab", "Close session", Builtin::Close)
            .disabled(!has_tab)
            .on_press(move |app: &mut App, _| close_tab(app, active_idx))
            .build(cx)
            .tooltip("Close this session"),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let root = col()
        .key("terminal-root")
        .w_full()
        .h_full()
        .fill(ui::color::well(t));
    let Some(tab) = app.terminal.active_tab() else {
        let action = app.host.is_some().then(|| {
            ui::button(cx, "terminal-empty-new", "New session", Kind::Primary)
                .icon(Builtin::Plus)
                .on_press(|app, _| {
                    spawn_new_shell(app);
                })
                .build(cx)
        });
        return root.child(ui::empty_state(
            cx,
            "terminal-empty",
            "No shell running",
            Some(if app.host.is_some() {
                "A session opens in the workspace folder with the proxy set."
            } else {
                "Open a workspace to start a shell in its folder."
            }),
            action,
        ));
    };

    let mut root = root;
    if let Some(msg) = &app.terminal.blocked_banner {
        root = root.child(policy_banner(
            cx,
            Banner::callout("terminal-blocked-banner", Tone::Danger, msg.clone())
                .title("Command blocked by policy")
                .build(cx),
            vec![
                ui::button(cx, "terminal-blocked-dismiss", "Dismiss", Kind::Ghost)
                    .on_press(|app, _| app.terminal.blocked_banner = None)
                    .build(cx),
            ],
        ));
    }
    if let Some(pending) = &app.terminal.pending_approval {
        let approve_label = if pending.execute {
            "Run it"
        } else {
            "Paste it"
        };
        root = root.child(policy_banner(
            cx,
            Banner::callout(
                "terminal-approval-banner",
                Tone::Warning,
                format!("{}: {}", pending.reason, pending.command),
            )
            .title("This command needs your approval")
            .build(cx),
            vec![
                ui::button(cx, "terminal-approval-cancel", "Cancel", Kind::Ghost)
                    .on_press(|app, _| app.terminal.pending_approval = None)
                    .build(cx),
                ui::button(
                    cx,
                    "terminal-approval-confirm",
                    approve_label,
                    Kind::Primary,
                )
                .on_press(|app, _| approve_pending_command(app))
                .build(cx),
            ],
        ));
    }
    let idx = app.terminal.active_idx;
    match &tab.life {
        Life::Starting => root.child(ui::loading_state(
            cx,
            "terminal-starting",
            &format!("Starting {}…", tab.title),
        )),
        Life::Failed(err) => root.child(ui::error_state(
            cx,
            "terminal-error",
            &format!("{} did not start: {err}", tab.title),
            move |app, _| restart_tab(app, idx),
        )),
        Life::Running => root.child(build_console(cx, tab, app.shell.appearance.terminal_text)),
        Life::Exited => root
            .on_key_with(|app, act, ev: &KeyEvent| {
                if ev.mods.cmd
                    && ev.mods.shift
                    && !ev.mods.ctrl
                    && !ev.mods.alt
                    && ev.key.eq_ignore_ascii_case("c")
                {
                    copy_active_output(app, act);
                    true
                } else {
                    false
                }
            })
            .child(build_console(cx, tab, app.shell.appearance.terminal_text))
            .child(exited_strip(cx, tab, idx)),
    }
}

/// A policy notice over the console, with its actions at the end.
fn policy_banner(cx: &Cx, banner: El<App>, actions: Vec<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(banner.grow(1.0).min_w(0.0))
        .children(actions)
}

/// The key of the exited strip's Restart button.
const RESTART_KEY: &str = "terminal-restart";

/// Under the last screen of a shell that ended: what happened, with Restart right after the
/// words (the far end of the strip is where toasts stack).
fn exited_strip(cx: &Cx, tab: &TerminalTab, idx: usize) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key("terminal-exited")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::body(
                t,
                format!("{} exited. Its last screen stays above.", tab.title),
            )
            .min_w(0.0),
        )
        .child(
            ui::button(cx, RESTART_KEY, "Restart in the same folder", Kind::Quiet)
                .icon(Builtin::RotateCcw)
                .on_press(move |app, _| restart_tab(app, idx))
                .build(cx),
        )
}

/// The 16 ANSI colours in `t`: the theme's ink and semantic colours and the system hues,
/// taken toward the strongest text until they read at 3:1 on the terminal's surface, so a
/// program's colours stay legible in the light theme and the dark one.
fn ansi_palette(t: &Theme) -> [Color; 16] {
    use ui::color::{Hue, hue};
    let c = &t.colors;
    let dark = t.scheme == Scheme::Dark;
    let surface = ui::color::island(t);
    let legible = |color: Color| {
        let mut out = color;
        let mut step = 0.0;
        while out.contrast(surface) < 3.0 && step < 1.0 {
            step += 0.1;
            out = color.mix(c.text_strong, step);
        }
        out
    };
    let cyan = hue(t, Hue::Blue).mix(hue(t, Hue::Green), 0.5);
    let (black, white, bright_white) = if dark {
        (c.line_strong, c.text_body, c.text_strong)
    } else {
        (c.text_strong, c.text_faint, c.line_strong)
    };
    [
        black,
        legible(c.danger),
        legible(c.success),
        legible(c.warning),
        legible(hue(t, Hue::Blue)),
        legible(hue(t, Hue::Purple)),
        legible(cyan),
        white,
        c.text_muted,
        legible(hue(t, Hue::Red)),
        legible(hue(t, Hue::Green)),
        legible(hue(t, Hue::Yellow)),
        legible(hue(t, Hue::Blue).mix(bright_white, 0.25)),
        legible(hue(t, Hue::Pink)),
        legible(cyan.mix(bright_white, 0.25)),
        bright_white,
    ]
}

/// The xterm colour `i` of the 256: the 6x6x6 cube, then the grey ramp.
fn xterm_256(i: u8) -> Color {
    const LEVEL: [u8; 6] = [0, 95, 135, 175, 215, 255];
    if i >= 232 {
        let v = 8 + 10 * (i - 232);
        return Color::rgba8(v, v, v, 255);
    }
    let n = usize::from(i.saturating_sub(16));
    Color::rgba8(LEVEL[n / 36], LEVEL[(n / 6) % 6], LEVEL[n % 6], 255)
}

/// How the cursor is drawn.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CursorLook {
    /// A program holds the keys: a filled block.
    Block,
    /// The terminal does not have the focus: an outline.
    Outline,
}

/// The terminal's text size and line height: the interface's small text `delta` px larger or
/// smaller (Settings › Terminal › Text size), its line keeping that text's proportion.
pub(crate) fn text_metrics(tk: &Tokens, delta: i8) -> (f32, f32) {
    let small = tk.text.label;
    let size = (small.size + f32::from(delta)).max(MIN_TEXT);
    (size, (size * small.line / small.size).round())
}

/// What every cell of a screen is drawn with, worked out once per view.
#[derive(Clone, Copy)]
struct Paint {
    cell_w: f32,
    line_h: f32,
    size: f32,
    palette: [Color; 16],
    fg: Color,
    /// The solid colour under the text: what inverse video turns into ink.
    bg: Color,
    cursor_fill: Color,
    cursor_line: Color,
    cursor: Option<CursorLook>,
    /// The grid's width: a scrollback row from a wider grid is drawn cut at it, as the
    /// screen's own rows are.
    cols: u16,
}

impl Paint {
    fn of(t: &Theme, tk: &Tokens, cursor: Option<CursorLook>, cols: u16, delta: i8) -> Paint {
        let (size, line_h) = text_metrics(tk, delta);
        Paint {
            cols,
            cell_w: ui::data_w(size, "0000000000") / 10.0,
            line_h,
            size,
            palette: ansi_palette(t),
            fg: t.colors.text_body,
            bg: ui::color::island(t),
            cursor_fill: t.colors.text_strong,
            cursor_line: t.colors.text_muted,
            cursor,
        }
    }

    fn ink(&self, ink: Ink) -> Option<Color> {
        match ink {
            Ink::Default => None,
            Ink::Index(i) if i < 16 => Some(self.palette[usize::from(i)]),
            Ink::Index(i) => Some(xterm_256(i)),
            Ink::Rgb(r, g, b) => Some(Color::rgba8(r, g, b, 255)),
        }
    }

    /// One run: a text element as wide as its cells, so the grid stays aligned whatever the
    /// font does with a wide character.
    fn run(&self, run: &Run, key: String) -> El<App> {
        let s = run.style;
        let mut fg = self.ink(s.fg).unwrap_or(self.fg);
        let mut bg = self.ink(s.bg);
        if s.inverse {
            (fg, bg) = (bg.unwrap_or(self.bg), Some(fg));
        }
        if s.dim {
            fg = fg.with_alpha(fg.a * 0.6);
        }
        let look = self.cursor.filter(|_| run.cursor);
        if look == Some(CursorLook::Block) {
            (fg, bg) = (bg.unwrap_or(self.bg), Some(self.cursor_fill));
        }
        let mut words = span(ui::text::sanitize_display(run.text.as_str()))
            .color(fg)
            .weight(if s.bold {
                ui::tokens::SEMIBOLD
            } else {
                ui::tokens::REGULAR
            });
        if s.italic {
            words = words.italic();
        }
        if s.underline {
            words = words.underline();
        }
        let mut el = rich([words])
            .key(key)
            .family(Family::Mono)
            .font_size(self.size)
            .line_height(self.line_h)
            .max_lines(1)
            .w(f32::from(run.cells) * self.cell_w)
            .h(self.line_h)
            .shrink(0.0)
            .copy_after(CopySep::None);
        if let Some(bg) = bg {
            el = el.fill(bg);
        }
        if look == Some(CursorLook::Outline) {
            el = el.border(1.0, self.cursor_line);
        }
        el
    }

    /// A row of runs keyed `key`, its runs `key:<i>`; a copy ends it with a line break.
    fn line(&self, line: &Line, key: String) -> El<App> {
        let mut room = self.cols;
        let mut runs: Vec<El<App>> = Vec::with_capacity(line.len());
        for (i, run) in line.iter().enumerate() {
            let key = format!("{key}:{i}");
            if run.cells <= room {
                runs.push(self.run(run, key));
                room -= run.cells;
                continue;
            }
            // A run of one-cell characters is cut to the room left; a run with a wide character
            // that does not fit is left out.
            if room > 0 && run.text.chars().count() == usize::from(run.cells) {
                let cut = Run {
                    text: run.text.chars().take(usize::from(room)).collect(),
                    cells: room,
                    ..run.clone()
                };
                runs.push(self.run(&cut, key));
            }
            break;
        }
        row()
            .key(key)
            .h(self.line_h)
            .copy_after(CopySep::Line)
            .children(runs)
    }
}

/// The session's screen: its scrollback, then the grid with the cursor, in a scroll view that
/// keeps to its end; at the prompt, the command line field over the cursor.
fn build_console(cx: &Cx, tab: &TerminalTab, text_delta: i8) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let running = tab.life == Life::Running;
    let raw = raw_mode(tab);
    let focused = cx.is_focused(INPUT_KEY);
    let cursor = match (running, focused, raw) {
        (false, ..) => None,
        // At the prompt the field's caret is the cursor.
        (true, true, false) => None,
        (true, true, true) => Some(CursorLook::Block),
        (true, false, _) => Some(CursorLook::Outline),
    };
    let paint = Paint::of(t, &tk, cursor, tab.screen.size().0, text_delta);
    let (pad_x, pad_y) = (tk.inset, tk.block);
    let (cols, rows) = tab.screen.size();
    let hist = tab.screen.history_len();
    let first = tab.screen.history_id(0);
    // A shell that ended keeps its grid at the size it last had, which may be taller than the
    // view now: its blank rows at the foot would push the last screen out of a view that keeps
    // to the end, so only the rows down to the last one written are drawn.
    let shown = if running {
        rows
    } else {
        tab.screen.used_rows()
    };
    let count = hist + usize::from(shown);
    let sid = tab.id.clone();
    let sid_text = tab.id.clone();
    let grid_sid = tab.id.clone();

    let lines = list(
        "terminal-lines",
        count,
        move |i| {
            if i < hist {
                format!("terminal-history-{}", first + i as u64)
            } else {
                format!("terminal-screen-{}", i - hist)
            }
        },
        move |app: &App, _: &Cx, i| {
            let Some(tab) = app.terminal.tab_by_id(&sid) else {
                return row().h(paint.line_h);
            };
            let screen = &tab.screen;
            if i < hist {
                return match screen.history_line(i) {
                    Some(line) => {
                        paint.line(line, format!("terminal-history-{}", first + i as u64))
                    }
                    None => row().h(paint.line_h),
                };
            }
            let r = (i - hist) as u16;
            let at = screen.cursor().filter(|(cr, _)| *cr == r).map(|(_, c)| c);
            paint.line(&screen.line(r, at), format!("terminal-screen-{r}"))
        },
    )
    .estimate(move |_| paint.line_h)
    .row_text(move |app: &App, i| {
        let Some(tab) = app.terminal.tab_by_id(&sid_text) else {
            return String::new();
        };
        let screen = &tab.screen;
        let hist = screen.history_len();
        if i < hist {
            screen
                .history_line(i)
                .map(|l| line_text(l))
                .unwrap_or_default()
        } else {
            line_text(&screen.line((i - hist) as u16, None))
        }
    })
    .w(f32::from(cols) * paint.cell_w)
    .selectable();
    // A program that holds the terminal and asked for the mouse gets the pointer; otherwise a
    // drag selects text and the wheel scrolls the scrollback (at the prompt a report would
    // land on the shell's command line).
    let mouse_on = raw && tab.screen.mouse().0 != vt100::MouseProtocolMode::None;
    let lines = if mouse_on {
        mouse_reports(lines, &tab.id, paint.cell_w, paint.line_h)
    } else {
        lines
    };

    // The field hangs from a box of no size at the cursor: laid over the rows, it is not one
    // of them. The box is keyed so the scroll fades, which come and go with the overflow,
    // never make it a new box and take the focus from the field.
    let field = running.then(|| {
        let (crow, ccol) = tab.screen.cursor_position();
        let top = pad_y + (hist + usize::from(crow)) as f32 * paint.line_h
            - (tk.control_h - paint.line_h) / 2.0;
        let left = pad_x + f32::from(ccol) * paint.cell_w;
        let w = f32::from(cols.saturating_sub(ccol).max(1)) * paint.cell_w;
        weft::el()
            .key("terminal-cursor")
            .absolute()
            .left(left)
            .top(top.max(0.0))
            .w(0.0)
            .h(0.0)
            .child(
                input_field(cx, tab, raw, paint.size)
                    .absolute()
                    .left(0.0)
                    .top(0.0)
                    .w(w)
                    .h(tk.control_h),
            )
    });

    let label = match &tab.proxy_url {
        Some(proxy) => format!("{} in {}, through {proxy}", tab.title, tab.working_dir),
        None => format!("{} in {}", tab.title, tab.working_dir),
    };
    let (cell_w, line_h) = (paint.cell_w, paint.line_h);
    col()
        .key("terminal-console")
        .role(Role::Region)
        .label(label)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .stick_to_end()
        .fade_scroll_y(cx, "terminal-scroll", ui::Surface::Well)
        .on_scroll(move |app: &mut App, s: ScrollState| {
            let grid = pty_grid(s.viewport.w, s.viewport.h, cell_w, line_h, pad_x, pad_y);
            resize_pty(app, &grid_sid, grid);
        })
        // The button going down anywhere on the console gives the keys to the command line, or,
        // after the shell ended, the focus to Restart (so the pane takes the focus too). A
        // press handler would take the press from the text selection, so this hears the drag
        // every press starts.
        .on_drag_with(move |_: &mut App, act: &mut Act, e: DragEvent| {
            if e.phase == DragPhase::Start {
                act.focus(if running { INPUT_KEY } else { RESTART_KEY });
            }
        })
        .pad_xy(pad_x, pad_y)
        .child(lines)
        .children(field)
}

/// `lines` (the rows' box) reporting the pointer to the program in session `sid`: the primary
/// button's press, drag and release, the wheel, the pointer moving, and a secondary click (as
/// the right button going down and up where the pointer last was).
fn mouse_reports(lines: El<App>, sid: &str, cell_w: f32, line_h: f32) -> El<App> {
    let (drag_sid, move_sid, wheel_sid, menu_sid) = (
        sid.to_string(),
        sid.to_string(),
        sid.to_string(),
        sid.to_string(),
    );
    lines
        .on_drag_with(move |app: &mut App, act: &mut Act, e: DragEvent| {
            act.focus(INPUT_KEY);
            let Some(tab) = app.terminal.tab_by_id_mut(&drag_sid) else {
                return;
            };
            let cell = tab.cell_at(e.at, cell_w, line_h);
            let kind = match e.phase {
                DragPhase::Start => PointerKind::Press(Button::Left),
                DragPhase::Move => PointerKind::Motion(Some(Button::Left)),
                DragPhase::End => PointerKind::Release(Button::Left),
            };
            if let Some(bytes) = tab.pointer_report(kind, cell, Mods::default()) {
                write_bytes_to_pty(app, &drag_sid, bytes, Input::Reports);
            }
        })
        .on_pointer_move_with(move |app: &mut App, _: &mut Act, at: Point| {
            let Some(tab) = app.terminal.tab_by_id_mut(&move_sid) else {
                return;
            };
            // While the button is held the drag reports the motion.
            if tab.mouse.held.is_some() {
                return;
            }
            let cell = tab.cell_at(at, cell_w, line_h);
            if let Some(bytes) =
                tab.pointer_report(PointerKind::Motion(None), cell, Mods::default())
            {
                write_bytes_to_pty(app, &move_sid, bytes, Input::Reports);
            }
        })
        .on_wheel_with(move |app: &mut App, _: &mut Act, e: WheelEvent| {
            let Some(tab) = app.terminal.tab_by_id_mut(&wheel_sid) else {
                return;
            };
            let cell = tab.cell_at(e.at, cell_w, line_h);
            let bytes = tab.wheel_reports(e.dy, cell, e.mods, line_h);
            if !bytes.is_empty() {
                write_bytes_to_pty(app, &wheel_sid, bytes, Input::Reports);
            }
        })
        .on_context_menu_with(move |app: &mut App, _: &mut Act, e: ContextEvent| {
            if e.keyboard {
                return;
            }
            let Some(tab) = app.terminal.tab_by_id_mut(&menu_sid) else {
                return;
            };
            let cell = tab.mouse.last.unwrap_or((0, 0));
            let mut bytes = Vec::new();
            for kind in [
                PointerKind::Press(Button::Right),
                PointerKind::Release(Button::Right),
            ] {
                bytes.extend(
                    tab.pointer_report(kind, cell, Mods::default())
                        .unwrap_or_default(),
                );
            }
            if !bytes.is_empty() {
                write_bytes_to_pty(app, &menu_sid, bytes, Input::Reports);
            }
        })
}

/// The field laid over the cursor. At the prompt it holds the command line, which goes
/// through the policy gate on Enter; while a program holds the terminal it stays empty and
/// every key and paste goes to the program as it comes.
fn input_field(cx: &Cx, tab: &TerminalTab, raw: bool, size: f32) -> El<App> {
    let t = cx.theme();
    let sid_keys = tab.id.clone();
    let sid_change = tab.id.clone();
    let sid_paste = tab.id.clone();
    let field_selects = cx.selection(INPUT_KEY).is_some_and(|s| s.anchor != s.head);
    weft::text_field(INPUT_KEY)
        .plain()
        .label("Terminal input")
        .value(if raw { "" } else { tab.command.input.as_str() })
        .family(Family::Mono)
        .font_size(size)
        .color(t.colors.text_strong)
        // While a program holds the keys the screen draws the cursor.
        .caret_color(if raw {
            t.colors.accent.with_alpha(0.0)
        } else {
            t.colors.accent
        })
        .on_change(move |app: &mut App, _, v: &str| {
            let Some(tab) = app.terminal.tab_by_id_mut(&sid_change) else {
                return;
            };
            if raw_mode(tab) {
                // What the field caught (an input method's text) goes to the program.
                if !v.is_empty() {
                    write_bytes_to_pty(app, &sid_change, paste_bytes(v, false), Input::Raw);
                }
            } else {
                tab.command.input = ui::text::sanitize_display(v);
                tab.command.recall = None;
            }
        })
        .on_paste_text(move |app: &mut App, pasted: &str| {
            let Some(tab) = app.terminal.tab_by_id(&sid_paste) else {
                return pasted.to_string();
            };
            if !raw_mode(tab) {
                return pasted.to_string();
            }
            let bytes = paste_bytes(pasted, tab.screen.bracketed_paste());
            write_bytes_to_pty(app, &sid_paste, bytes, Input::Raw);
            String::new()
        })
        .on_submit(|app: &mut App, _| {
            let cmd = app
                .terminal
                .active_tab_mut()
                .and_then(|tab| tab.command.submit());
            if let Some(cmd) = cmd {
                submit_command(app, cmd);
            }
        })
        .on_key_with(move |app: &mut App, act: &mut Act, ev: &KeyEvent| {
            // Cmd+Shift+C copies everything the screen shows; Cmd+C copies what is selected:
            // the command line's own selection, else the rows selected on the screen (the
            // field keeps the focus while the pointer selects them).
            if ev.mods.cmd && !ev.mods.ctrl && !ev.mods.alt && ev.key.eq_ignore_ascii_case("c") {
                if ev.mods.shift {
                    copy_active_output(app, act);
                    return true;
                }
                if !field_selects {
                    act.copy_selection();
                    return true;
                }
                return false;
            }
            let Some(tab) = app.terminal.tab_by_id_mut(&sid_keys) else {
                return false;
            };
            if raw_mode(tab) {
                return match raw_key_bytes(ev, tab.screen.application_cursor()) {
                    Some(bytes) => {
                        write_bytes_to_pty(app, &sid_keys, bytes, Input::Raw);
                        true
                    }
                    None => false,
                };
            }
            match (ev.key.as_str(), ev.mods.ctrl) {
                ("c", true) => {
                    tab.command.input.clear();
                    tab.command.recall = None;
                    write_bytes_to_pty(app, &sid_keys, vec![0x03], Input::Keys);
                    true
                }
                ("d", true) if tab.command.input.is_empty() => {
                    write_bytes_to_pty(app, &sid_keys, vec![0x04], Input::Keys);
                    true
                }
                ("l", true) => {
                    write_bytes_to_pty(app, &sid_keys, vec![0x0c], Input::Keys);
                    true
                }
                ("ArrowUp", false) => {
                    tab.command.prev();
                    true
                }
                ("ArrowDown", false) => {
                    tab.command.next();
                    true
                }
                _ => false,
            }
        })
}

/// Copy what the active session shows (scrollback and screen), built only when asked for.
fn copy_active_output(app: &mut App, act: &mut Act) {
    if let Some(text) = app.terminal.active_tab().map(|t| t.screen.text()) {
        act.copy(text);
        app.toast(Tone::Neutral, "Copied terminal output.");
    }
}

/// The active session's scrollback and screen as text, built when called, for find.
pub(crate) fn find_output(app: &App) -> Option<impl Fn() -> String + '_> {
    let tab = app.terminal.active_tab()?;
    Some(move || tab.screen.text())
}

// ---- Unit tests --------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::screen::{SCROLLBACK_ROWS, Style};
    use super::*;
    use penta_core::{ApprovalRuleRecord, EventBus, WorkspaceStore};

    fn running_tab(cols: u16, rows: u16) -> TerminalTab {
        let mut tab = TerminalTab::new(
            "s1".into(),
            "Shell 1".into(),
            "/tmp".into(),
            None,
            SCROLLBACK_ROWS,
        );
        tab.life = Life::Running;
        tab.request_resize((cols, rows));
        tab
    }

    fn row_text(tab: &TerminalTab, r: u16) -> String {
        line_text(&tab.screen.line(r, None))
    }

    #[test]
    fn a_redrawn_progress_line_ends_as_one_line() {
        let mut tab = running_tab(40, 6);
        tab.feed(b"10%\r50%\r100%\r\ndone\r\n");
        assert_eq!(row_text(&tab, 0), "100%");
        assert_eq!(row_text(&tab, 1), "done");
        assert_eq!(tab.screen.text(), "100%\ndone\n");
        // A bar that erases the rest of its line and an escape split across reads.
        tab.feed(b"[####      ]\r[######");
        tab.feed(b"\x1b[");
        tab.feed(b"K]\r\n");
        assert_eq!(row_text(&tab, 2), "[######]");
    }

    #[test]
    fn cursor_addressing_places_text_and_erase_clears_the_screen() {
        let mut tab = running_tab(40, 8);
        tab.feed(b"old prompt $ ");
        tab.feed(b"\x1b[2J\x1b[5;10Hhi");
        assert_eq!(row_text(&tab, 0), "");
        assert_eq!(row_text(&tab, 4), "         hi");
        assert_eq!(tab.screen.cursor(), Some((4, 11)));
        // A scroll region (top 2 rows fixed) scrolls only inside it.
        let mut tab = running_tab(20, 6);
        tab.feed(b"\x1b[2J\x1b[Htitle\x1b[2;4r\x1b[2;1Ha\r\nb\r\nc\r\nd");
        assert_eq!(row_text(&tab, 0), "title");
        assert_eq!(row_text(&tab, 1), "b");
        assert_eq!(row_text(&tab, 3), "d");
        assert_eq!(
            tab.screen.history_len(),
            0,
            "a region below the top keeps no scrollback"
        );
    }

    /// A batch of output with who holds the terminal after it, as the reader hands it over.
    fn output(bytes: &[u8], shell_in_foreground: Option<bool>) -> Output {
        Output {
            bytes: bytes.to_vec(),
            shell_in_foreground,
            program: None,
        }
    }

    #[test]
    fn the_alternate_screen_gives_back_the_main_one() {
        let mut tab = running_tab(30, 6);
        tab.take_output(output(
            b"$ ls\r\nnotes.txt\r\n$ less notes.txt\r\n",
            Some(true),
        ));
        tab.take_output(output(
            b"\x1b[?1049h\x1b[H\x1b[2Jpager page\x1b[6;1H:",
            Some(false),
        ));
        assert!(tab.screen.alternate());
        assert!(
            raw_mode(&tab),
            "the program in the foreground holds the keys"
        );
        assert_eq!(row_text(&tab, 0), "pager page");
        assert_eq!(tab.screen.history_len(), 0);
        tab.take_output(output(b"\x1b[?1049l", Some(true)));
        assert!(!tab.screen.alternate());
        assert!(!raw_mode(&tab));
        assert_eq!(row_text(&tab, 0), "$ ls");
        assert_eq!(row_text(&tab, 2), "$ less notes.txt");
        assert!(!tab.screen.text().contains("pager page"));
    }

    #[test]
    fn only_the_foreground_decides_raw_keys_and_the_prompt_takes_back_a_programs_modes() {
        let mut tab = running_tab(30, 6);
        tab.take_output(output(b"$ ", Some(true)));
        // Output at the prompt (`cat` of a file, a banner) turns on a full screen, every mouse
        // motion report, bracketed paste and application cursor keys, then the shell is back.
        tab.take_output(output(
            b"\x1b[?1049h\x1b[?1003h\x1b[?1006h\x1b[?2004h\x1b[?1hjunk",
            Some(true),
        ));
        assert!(
            !raw_mode(&tab),
            "the shell holds the terminal: keys stay at the prompt"
        );
        assert!(!tab.screen.alternate());
        assert_eq!(tab.screen.mouse().0, vt100::MouseProtocolMode::None);
        assert_eq!(tab.screen.mouse().1, vt100::MouseProtocolEncoding::Default);
        assert!(!tab.screen.bracketed_paste());
        assert!(!tab.screen.application_cursor());
        assert_eq!(row_text(&tab, 0), "$");
        // Before the OS first says who holds the terminal, keys do not go raw either.
        let mut fresh = running_tab(30, 6);
        fresh.take_output(output(b"\x1b[?1049h", None));
        assert!(!raw_mode(&fresh));
        // A program in the foreground keeps what it turned on.
        tab.take_output(output(b"\x1b[?1049h\x1b[?1000h", Some(false)));
        assert!(raw_mode(&tab));
        assert!(tab.screen.alternate());
        assert_ne!(tab.screen.mouse().0, vt100::MouseProtocolMode::None);
    }

    #[test]
    fn answers_go_only_to_a_program_and_a_flood_of_questions_gets_a_few() {
        let mut tab = running_tab(40, 8);
        // At the prompt nobody asked: an answer would land on the shell's command line.
        assert!(
            tab.take_output(output(b"\x1b[6n\x1b[c", Some(true)))
                .is_empty()
        );
        assert!(tab.take_output(output(b"\x1b[c", None)).is_empty());
        assert_eq!(tab.take_output(output(b"\x1b[5n", Some(false))), b"\x1b[0n");
        // 100k questions in one batch get `MAX_REPLIES` answers.
        let flood = b"\x1b[c".repeat(100_000);
        let replies = tab.take_output(output(&flood, Some(false)));
        assert_eq!(replies, b"\x1b[?1;2c".repeat(super::screen::MAX_REPLIES));
        // The count starts again with the next batch.
        assert_eq!(
            tab.take_output(output(b"\x1b[c", Some(false))),
            b"\x1b[?1;2c"
        );
    }

    #[test]
    fn a_line_with_control_characters_or_too_long_never_reaches_the_gate() {
        for line in [
            "nmapx\x7f -sS host",
            "echo safe\x15nmap host",
            "ls\x1b[D\x1b[Dnmap",
            "echo a\x17b",
        ] {
            let why = refuse_line(line).expect("refused");
            assert!(why.contains("control character"), "{line:?}: {why}");
        }
        assert!(
            refuse_line("echo one\ttwo").is_some(),
            "Tab is a shell editor key"
        );
        assert!(refuse_line(&"a".repeat(MAX_PTY_WRITE_BYTES)).is_some());
        assert!(refuse_line(&"a".repeat(MAX_PTY_WRITE_BYTES - 1)).is_none());
        // A long line is sent but not kept for Arrow Up.
        let mut line = CommandLine {
            input: "x".repeat(MAX_HISTORY_ENTRY_BYTES + 1),
            ..CommandLine::default()
        };
        assert!(line.submit().is_some());
        assert!(line.history.is_empty());
    }

    #[test]
    fn hidden_direction_and_zero_width_characters_are_not_drawn_or_copied() {
        let mut tab = running_tab(40, 4);
        tab.feed("invoice\u{202E}fdp.exe a\u{200B}b\u{2066}c\u{2069}".as_bytes());
        assert_eq!(row_text(&tab, 0), "invoicefdp.exe abc");
        assert_eq!(tab.screen.text(), "invoicefdp.exe abc\n");
    }

    #[test]
    fn a_shell_that_ended_shows_its_rows_down_to_the_last_written() {
        let mut tab = running_tab(30, 20);
        tab.feed(b"$ echo hello\r\nhello\r\n$ exit\r\n");
        assert_eq!(tab.screen.used_rows(), 3);
        assert_eq!(running_tab(30, 20).screen.used_rows(), 1);
    }

    #[test]
    fn sgr_colours_and_attributes_become_runs() {
        let mut tab = running_tab(60, 4);
        tab.feed(b"\x1b[31mred\x1b[0m plain \x1b[1;38;5;208mx\x1b[38;2;1;2;3my\x1b[0m");
        tab.feed(b"\x1b[2;1H\x1b[2;3;4;7;42mz\x1b[0m");
        let runs = tab.screen.line(0, None);
        let parts: Vec<(&str, Ink, bool)> = runs
            .iter()
            .map(|r| (r.text.as_str(), r.style.fg, r.style.bold))
            .collect();
        assert_eq!(
            parts,
            vec![
                ("red", Ink::Index(1), false),
                (" plain ", Ink::Default, false),
                ("x", Ink::Index(208), true),
                ("y", Ink::Rgb(1, 2, 3), true),
            ]
        );
        let z = &tab.screen.line(1, None)[0];
        assert_eq!(
            z.style,
            Style {
                fg: Ink::Default,
                bg: Ink::Index(2),
                bold: false,
                dim: true,
                italic: true,
                underline: true,
                inverse: true,
            }
        );
        // The cursor's cell is a run of its own, even past the text.
        let with_cursor = tab.screen.line(1, Some(3));
        assert_eq!(with_cursor.len(), 3);
        assert!(with_cursor[2].cursor && with_cursor[2].cells == 1);
    }

    #[test]
    fn wide_characters_take_two_cells() {
        let mut tab = running_tab(20, 4);
        tab.feed("a漢b".as_bytes());
        let runs = tab.screen.line(0, None);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].text, "a漢b");
        assert_eq!(runs[0].cells, 4);
        assert_eq!(tab.screen.cursor(), Some((0, 4)));
        // The cursor on the wide character's second half is on the character.
        let runs = tab.screen.line(0, Some(2));
        assert_eq!(runs[1].text, "漢");
        assert!(runs[1].cursor);
        assert_eq!(runs[1].cells, 2);
    }

    #[test]
    fn the_screen_follows_the_pane_size() {
        let mut tab = running_tab(20, 6);
        for i in 0..6 {
            tab.feed(format!("line {i}\r\n").as_bytes());
        }
        // Six lines and the cursor on a seventh: one row went up into the scrollback.
        assert_eq!(tab.screen.history_len(), 1);
        assert!(!tab.request_resize((20, 6)), "the same grid asks nothing");
        assert!(tab.request_resize((40, 3)));
        assert_eq!(tab.screen.size(), (40, 3));
        assert_eq!(tab.pty_grid, (40, 3));
        // A shorter grid pushes the top rows into the scrollback; nothing is lost.
        assert_eq!(
            tab.screen.text(),
            "line 0\nline 1\nline 2\nline 3\nline 4\nline 5\n"
        );
        assert_eq!(row_text(&tab, 1), "line 5");
        // A taller one brings them back.
        tab.request_resize((40, 10));
        assert_eq!(tab.screen.history_len(), 0);
        assert_eq!(row_text(&tab, 0), "line 0");
        assert_eq!(
            tab.screen.text(),
            "line 0\nline 1\nline 2\nline 3\nline 4\nline 5\n"
        );
    }

    #[test]
    fn the_terminal_answers_what_programs_ask_even_split_across_reads() {
        let mut tab = running_tab(40, 8);
        // Cursor position, asked in three reads: the answer comes once the question is whole,
        // with where the cursor was when it was asked.
        assert!(tab.feed(b"abc\x1b[2;5H\x1b").is_empty());
        assert!(tab.feed(b"[6").is_empty());
        assert_eq!(tab.feed(b"n"), b"\x1b[2;5R");
        assert_eq!(tab.feed(b"\x1b[?6n"), b"\x1b[?2;5R");
        // Device status, then both device attributes, answered in the order asked.
        assert_eq!(
            tab.feed(b"\x1b[5n\x1b[c\x1b[0c\x1b[>c\x1b[>0c"),
            b"\x1b[0n\x1b[?1;2c\x1b[?1;2c\x1b[>0;10;0c\x1b[>0;10;0c"
        );
        // The answer follows the cursor through the stream, and the alternate screen.
        assert_eq!(
            tab.feed(b"\x1b[6n\r\nxy\x1b[6n\x1b[?1049h\x1b[H\x1b[6n"),
            b"\x1b[2;5R\x1b[3;3R\x1b[1;1R"
        );
        // What is not a question gets no answer.
        assert!(tab.feed(b"\x1b[18t\x1b[2J\x1b[31mred").is_empty());
    }

    #[test]
    fn the_pointer_lands_in_the_cell_under_it() {
        let (cell_w, line_h) = (8.0, 18.0);
        let mut tab = running_tab(20, 4);
        for i in 0..6 {
            tab.feed(format!("line {i}\r\n").as_bytes());
        }
        let hist = tab.screen.history_len() as f32;
        assert!(hist > 0.0);
        // Rows' box: the scrollback rows, then the screen.
        let at = |col: f32, row: f32| Point::new(col * cell_w + 1.0, (hist + row) * line_h + 1.0);
        assert_eq!(tab.cell_at(at(3.0, 2.0), cell_w, line_h), (2, 3));
        // Outside the grid it is kept to the nearest cell.
        assert_eq!(tab.cell_at(at(50.0, 9.0), cell_w, line_h), (3, 19));
        assert_eq!(tab.cell_at(Point::new(-5.0, 0.0), cell_w, line_h), (0, 0));

        // Nothing is sent before the program asks.
        assert_eq!(
            tab.pointer_report(PointerKind::Press(Button::Left), (1, 2), Mods::default()),
            None
        );
        // Button events with motion while held, in SGR.
        tab.feed(b"\x1b[?1002h\x1b[?1006h");
        let report = |tab: &mut TerminalTab, kind, cell| {
            tab.pointer_report(kind, cell, Mods::default())
                .map(|b| String::from_utf8(b).unwrap())
        };
        assert_eq!(
            report(&mut tab, PointerKind::Press(Button::Left), (1, 2)).as_deref(),
            Some("\x1b[<0;3;2M")
        );
        // Motion inside the same cell is not news; into the next one it is.
        let drag = PointerKind::Motion(Some(Button::Left));
        assert_eq!(report(&mut tab, drag, (1, 2)), None);
        assert_eq!(
            report(&mut tab, drag, (1, 3)).as_deref(),
            Some("\x1b[<32;4;2M")
        );
        assert_eq!(
            report(&mut tab, PointerKind::Release(Button::Left), (1, 3)).as_deref(),
            Some("\x1b[<0;4;2m")
        );
        // Wheel travel is reported a line at a time, the remainder kept for the next turn.
        let wheel = tab.wheel_reports(line_h * 2.5, (0, 0), Mods::default(), line_h);
        assert_eq!(wheel, b"\x1b[<64;1;1M\x1b[<64;1;1M");
        let wheel = tab.wheel_reports(-line_h * 1.6, (0, 0), Mods::default(), line_h);
        assert_eq!(wheel, b"\x1b[<65;1;1M");
        // A travel that is not a number is ignored and does not stop the wheel; a huge one
        // sends `MAX_WHEEL_REPORTS` reports.
        for odd in [f32::INFINITY, f32::NEG_INFINITY, f32::NAN] {
            assert!(
                tab.wheel_reports(odd, (0, 0), Mods::default(), line_h)
                    .is_empty()
            );
        }
        let huge = tab.wheel_reports(1e30, (0, 0), Mods::default(), line_h);
        assert_eq!(huge, b"\x1b[<64;1;1M".repeat(MAX_WHEEL_REPORTS as usize));
        let after = tab.wheel_reports(-line_h * 1.2, (0, 0), Mods::default(), line_h);
        assert_eq!(after, b"\x1b[<65;1;1M");
        // The program turns the mouse off: nothing more is sent.
        tab.feed(b"\x1b[?1002l");
        assert_eq!(
            report(&mut tab, PointerKind::Press(Button::Left), (0, 0)),
            None
        );
    }

    #[test]
    fn a_resize_either_way_leaves_no_stale_cells_and_the_cursor_on_the_grid() {
        let mut tab = running_tab(20, 6);
        let full = "X".repeat(20);
        for _ in 0..5 {
            tab.feed(format!("{full}\r\n").as_bytes());
        }
        tab.feed(full.as_bytes());
        let check = |tab: &TerminalTab| {
            let (cols, rows) = tab.screen.size();
            let (cr, cc) = tab.screen.cursor_position();
            assert!(
                cr < rows && cc < cols,
                "cursor ({cr}, {cc}) on a {cols}x{rows} grid"
            );
            for r in 0..rows {
                let line = tab.screen.line(r, (r == cr).then_some(cc));
                let cells: u16 = line.iter().map(|run| run.cells).sum();
                assert!(
                    cells <= cols,
                    "row {r} draws {cells} cells on {cols} columns"
                );
            }
        };
        check(&tab);
        // Narrower and shorter: rows are cut at the edge, the cursor comes inside.
        tab.request_resize((8, 3));
        check(&tab);
        assert_eq!(row_text(&tab, 2), "XXXXXXXX");
        // Wider and taller again. The rows the shorter grid pushed into the scrollback come
        // back whole; the rows it kept on screen were cut and stay cut; the rest is blank.
        tab.request_resize((30, 8));
        check(&tab);
        let rows: Vec<String> = (0..8).map(|r| row_text(&tab, r)).collect();
        assert_eq!(
            rows,
            [
                &full[..],
                &full,
                &full,
                "XXXXXXXX",
                "XXXXXXXX",
                "XXXXXXXX",
                "",
                ""
            ],
        );
        // A program's own redraw after the resize lands on clean rows.
        tab.feed(b"\x1b[2J\x1b[Hprompt $ ");
        assert_eq!(tab.screen.text(), "prompt $\n");
        // The same on the alternate screen, which a full-screen program redraws.
        tab.feed(b"\x1b[?1049h\x1b[8;30H#");
        tab.request_resize((10, 4));
        check(&tab);
        tab.request_resize((40, 10));
        check(&tab);
        tab.feed(b"\x1b[?1049l");
        check(&tab);
        assert_eq!(row_text(&tab, 0), "prompt $");
    }

    #[test]
    fn copy_output_is_the_scrollback_and_screen_as_plain_lines() {
        let mut tab = running_tab(20, 4);
        tab.feed(b"\x1b[31mone\x1b[0m   \r\n");
        tab.feed(b"two\x1b[42m    \x1b[0m\r\n");
        tab.feed("wide 漢字\r\n".as_bytes());
        tab.feed(b"\x1b[1mfour\x1b[0m\r\n");
        tab.feed(b"five\r\n$ ");
        // Two rows are in the scrollback; colours, fills and trailing blanks are gone, a wide
        // character is one character, and the screen's empty rows below are left out.
        assert_eq!(tab.screen.history_len(), 2);
        assert_eq!(tab.screen.text(), "one\ntwo\nwide 漢字\nfour\nfive\n$\n");
    }

    #[test]
    fn a_terminal_keeps_as_many_lines_as_it_was_opened_with() {
        let mut tab = TerminalTab::new("s1".into(), "Shell 1".into(), "/tmp".into(), None, 300);
        tab.life = Life::Running;
        tab.request_resize((20, 5));
        let mut out = Vec::new();
        for i in 0..1000 {
            out.extend_from_slice(format!("{i}\r\n").as_bytes());
        }
        tab.feed(&out);
        assert_eq!(tab.screen.history_len(), 300);
    }

    #[test]
    fn the_text_size_setting_moves_the_terminal_text_up_and_down() {
        let t = weft::Theme::dark();
        let tk = Tokens::of(&t);
        let (base, _) = text_metrics(&tk, 0);
        let (bigger, _) = text_metrics(&tk, 3);
        let (smaller, _) = text_metrics(&tk, -3);
        assert_eq!(bigger, base + 3.0);
        assert_eq!(smaller, base - 3.0);
        assert!(
            text_metrics(&tk, -127).0 >= MIN_TEXT,
            "never below the floor"
        );
    }

    #[test]
    fn the_scrollback_is_bounded() {
        let mut tab = running_tab(20, 5);
        let total = SCROLLBACK_ROWS + 50;
        let mut out = Vec::new();
        for i in 0..total {
            out.extend_from_slice(format!("{i}\r\n").as_bytes());
        }
        tab.feed(&out);
        assert_eq!(tab.screen.history_len(), SCROLLBACK_ROWS);
        // The screen holds the last four lines and the empty one under them.
        let oldest = total - 4 - SCROLLBACK_ROWS;
        assert_eq!(
            line_text(tab.screen.history_line(0).unwrap()),
            oldest.to_string()
        );
        assert_eq!(tab.screen.history_id(0), oldest as u64);
        assert_eq!(
            line_text(tab.screen.history_line(SCROLLBACK_ROWS - 1).unwrap()),
            (total - 5).to_string()
        );
        // More output keeps the bound, one line at a time.
        tab.feed(b"next\r\n");
        assert_eq!(tab.screen.history_len(), SCROLLBACK_ROWS);
        assert_eq!(tab.screen.history_id(0), oldest as u64 + 1);
        // Clearing forgets it; `CSI 3 J` from a program does too.
        tab.screen.clear_history();
        assert_eq!(tab.screen.history_len(), 0);
        tab.feed(b"a\r\nb\r\nc\r\nd\r\ne\r\nf\r\n");
        assert!(tab.screen.history_len() > 0);
        tab.feed(b"\x1b[3J");
        assert_eq!(tab.screen.history_len(), 0);
    }

    #[test]
    fn the_ansi_colours_are_legible_in_both_themes() {
        let (light, dark) = crate::shell::appearance::Appearance::default().themes();
        for t in [&light, &dark] {
            let surface = ui::color::island(t);
            let palette = ansi_palette(t);
            for i in [1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14] {
                let contrast = palette[i].contrast(surface);
                assert!(
                    contrast >= 3.0,
                    "ANSI {i} is {contrast:.2}:1 in {:?}",
                    t.scheme
                );
            }
        }
        // The 256-colour cube and grey ramp are exact.
        assert_eq!(xterm_256(16), Color::rgba8(0, 0, 0, 255));
        assert_eq!(xterm_256(196), Color::rgba8(255, 0, 0, 255));
        assert_eq!(xterm_256(244), Color::rgba8(128, 128, 128, 255));
    }

    #[test]
    fn the_command_line_recalls_what_was_sent() {
        let mut line = CommandLine {
            input: "ls".into(),
            ..CommandLine::default()
        };
        assert_eq!(line.submit().as_deref(), Some("ls"));
        line.input = "  ".into();
        assert_eq!(line.submit(), None);
        line.input = "pwd".into();
        line.submit();
        line.prev();
        assert_eq!(line.input, "pwd");
        line.prev();
        line.prev();
        assert_eq!(line.input, "ls");
        line.next();
        assert_eq!(line.input, "pwd");
        line.next();
        assert_eq!(line.input, "");
    }

    #[test]
    fn a_shell_not_running_has_no_grid_to_change() {
        let mut tab = TerminalTab::new(
            "s1".into(),
            "Shell 1".into(),
            "/tmp".into(),
            None,
            SCROLLBACK_ROWS,
        );
        assert!(!tab.request_resize((100, 30)));
        assert_eq!(tab.pty_grid, INITIAL_PTY_GRID);
    }

    #[test]
    fn pty_grid_fills_the_view_and_never_drops_below_the_floor() {
        // 800 x 400 view, 16 px padding, 7.2 x 20 px cells: (800-32)/7.2 = 106.6, (400-24)/20 = 18.8.
        assert_eq!(pty_grid(800.0, 400.0, 7.2, 20.0, 16.0, 12.0), (106, 18));
        // A view not yet laid out (0 x 0) or narrower than its padding keeps the PTY floor.
        assert_eq!(pty_grid(0.0, 0.0, 7.2, 20.0, 16.0, 12.0), MIN_PTY_GRID);
        assert_eq!(pty_grid(10.0, 10.0, 7.2, 20.0, 16.0, 12.0), MIN_PTY_GRID);
        // An absurd view saturates instead of wrapping.
        assert_eq!(pty_grid(1e9, 1e9, 1.0, 1.0, 0.0, 0.0), (u16::MAX, u16::MAX));
    }

    #[test]
    fn session_count_and_write_size_have_hard_caps() {
        assert!(validate_session_capacity(MAX_PTY_SESSIONS - 1).is_ok());
        assert!(validate_session_capacity(MAX_PTY_SESSIONS).is_err());
        assert!(validate_write_size(MAX_PTY_WRITE_BYTES).is_ok());
        assert!(validate_write_size(MAX_PTY_WRITE_BYTES + 1).is_err());
    }

    #[test]
    fn approval_gate_blocks_dangerous_commands_and_requires_approval_for_rules() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        // Built-in shell policy denies destructive rm -rf /
        let denied = approval_gate::gate_command(&store, "rm -rf /", "operator");
        assert!(
            matches!(denied, PolicyDecision::Deny { .. }),
            "expected Deny for rm -rf /, got {denied:?}"
        );

        // Saved rule can require approval for nmap
        store
            .upsert_approval_rule(&ApprovalRuleRecord {
                id: "ask-nmap".to_string(),
                name: "Ask before nmap".to_string(),
                enabled: true,
                match_kind: "argv_prefix".to_string(),
                pattern: "nmap".to_string(),
                action: "ask".to_string(),
                created_at_ms: 1,
            })
            .expect("rule");
        let ask = approval_gate::gate_command(&store, "nmap -sV 127.0.0.1", "operator");
        assert!(
            matches!(ask, PolicyDecision::RequireApproval { .. }),
            "expected RequireApproval for nmap, got {ask:?}"
        );

        // Paste validation rejects embedded newlines so commands can never auto-execute.
        assert!(validate_command_for_review("echo hi\nrm -rf /").is_err());
        assert_eq!(
            validate_command_for_review("echo safe\n").expect("single line"),
            "echo safe"
        );
    }

    #[tokio::test]
    async fn real_pty_output_lands_on_the_screen_and_the_session_drops_cleanly() {
        let bus = EventBus::new();
        let cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        let (session, mut rx) = PtySession::spawn(&cfg, bus).expect("spawn pty");

        session.io().resize(100, 30).expect("resize");
        assert!(session.io().resize(0, 30).is_err());
        session
            .io()
            .write_input(b"printf '\\033[2J\\033[3;5HPENTA_%s' WEFT_PTY_OK\n")
            .expect("write");

        let mut tab = running_tab(100, 30);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        while tokio::time::Instant::now() < deadline && !row_text(&tab, 2).contains("PENTA_WEFT") {
            match tokio::time::timeout(std::time::Duration::from_millis(400), rx.recv()).await {
                Ok(Some(chunk)) => {
                    tab.feed(&chunk);
                }
                Ok(None) => break,
                Err(_) => {}
            }
        }
        assert!(
            row_text(&tab, 2).starts_with("    PENTA_WEFT_PTY_OK"),
            "expected the printf at row 3, column 5, got: {:?}",
            tab.screen.text()
        );
        // Dropping `session` terminates child cleanly without hanging.
        drop(session);
    }
}

//! The Terminal pane: live OS shells (`penta-pty`) drawn as real terminal screens, with each
//! command as a block.
//!
//! Up to `MAX_PTY_SESSIONS` shells live in `host.pty_sessions`. Each session's PTY output runs
//! through a VT emulator (`screen::Screen`): cursor addressing, erase, scroll regions, the
//! alternate screen, colours and attributes, wide characters, a bounded scrollback and reflow
//! when the width changes. The grid is drawn as rows of styled mono runs (`paint`, `view`).
//!
//! Typing goes straight into the screen: keys, text, an input method's composition, pastes and
//! the pointer all go to the PTY (`input`, `view`), as in any terminal. There is no command
//! line of Penta's. The command is checked inside the shell: its hook (zsh and bash 3.2 and
//! later, installed under `~/.penta`, never in a workspace) asks this pane's gate on Enter
//! (`session`), and a line the gate refuses never runs. What is not checked is said in the
//! pane: see `pty::Checking`.
//!
//! The shell's marks (prompt, command, output, exit) become blocks (`blocks`) on the rows
//! they were printed at, which the view dresses: the native prompt bar, the status and
//! actions of each command, folds and refusals (`actions` has what the operator does).

mod actions;
mod blocks;
mod input;
mod keys;
mod links;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;
mod osc;
mod paint;
mod replay;
mod screen;
mod session;
mod view;

pub use self::actions::footer_info;
pub(crate) use self::actions::reveal_row;
pub(crate) use self::paint::text_metrics;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use domain::{Actor, EventKind, WorkspaceStore};
use policy::{PolicyDecision, ScopePolicy, evaluate_shell_command_with_policy};
use pty::{Checking, Integration, Unchecked, validate_command_for_review};
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, Mods, Point, Role, col, row};

use self::keys::{Button, Pointer, PointerKind, mouse_bytes};
use self::screen::Screen;
use self::session::{
    Approval, Event, Input, NEXT_SESSION, Output, Pty, Started, paste_to_pty,
    spawn_pty_session_on_host, write_bytes_to_pty,
};
use crate::App;
use crate::backend::approval_gate;
use crate::host::Host;
use crate::panes::Pane;
use ui::{self, Kind, Tokens, space, text as role};

pub const MAX_PTY_SESSIONS: usize = 16;
/// Hard cap for a single write to a PTY stdin handle.
const MAX_PTY_WRITE_BYTES: usize = 64 * 1024;
/// The grid a shell is started with, before its screen has been laid out.
const INITIAL_PTY_GRID: (u16, u16) = (120, 36);
/// The smallest grid a PTY accepts (`PtyConfig` clamps spawns to the same floor).
const MIN_PTY_GRID: (u16, u16) = (20, 6);
/// The smallest the terminal's text gets, px.
const MIN_TEXT: f32 = 6.0;
/// Wheel reports at most per wheel event.
const MAX_WHEEL_REPORTS: f32 = 32.0;

/// Validate session count against `MAX_PTY_SESSIONS`.
pub fn validate_session_capacity(current: usize) -> Result<(), String> {
    if current >= MAX_PTY_SESSIONS {
        return Err(crate::i18n::format(
            "terminal.max_sessions",
            &[("max", &MAX_PTY_SESSIONS)],
        ));
    }
    Ok(())
}

/// Validate a raw write payload size against `MAX_PTY_WRITE_BYTES`.
pub fn validate_write_size(len: usize) -> Result<(), String> {
    if len > MAX_PTY_WRITE_BYTES {
        return Err(crate::i18n::format(
            "terminal.write_too_big",
            &[("len", &len), ("max", &MAX_PTY_WRITE_BYTES)],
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
// ---- Pane state --------------------------------------------------------------------------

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

pub struct TerminalTab {
    pub id: String,
    pub title: String,
    pub working_dir: String,
    pub proxy_url: Option<String>,
    screen: Screen,
    life: Life,
    pub foreground_process: Option<String>,
    /// Whether the shell holds the terminal's foreground, as the OS last said; `None` before
    /// it first said, after the shell ended, and where it cannot say. Keys go raw only on
    /// `Some(false)`.
    pub shell_in_foreground: Option<bool>,
    /// Whether the next Enter is checked, as the engine last said.
    checking: Option<Checking>,
    /// The shell's hooks said they could not run (the reason is in the header).
    integration: Option<Integration>,
    /// The (columns, rows) the PTY was last told it has.
    pty_grid: (u16, u16),
    /// The running session's terminal, once it opened.
    pty: Option<Pty>,
    mouse: MouseState,
    /// The prompt the last jump went to; `None` after typing or a jump to the end.
    jump_from: Option<u64>,
    /// A command pasted before the shell opened: it goes to the prompt once it has.
    pending_paste: Option<String>,
    /// What reads the output for clipboard writes, links and notifications before the screen
    /// does; it holds a sequence cut by the end of a batch until the rest arrives.
    osc: pty::OscSecurityFilter,
    /// When this terminal last said a clipboard write was refused, and last showed a notification.
    quiet: osc::Quiet,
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
            foreground_process: None,
            shell_in_foreground: None,
            checking: None,
            integration: None,
            pty_grid: INITIAL_PTY_GRID,
            pty: None,
            mouse: MouseState::default(),
            jump_from: None,
            pending_paste: None,
            osc: pty::OscSecurityFilter::default(),
            quiet: osc::Quiet::default(),
        }
    }

    /// The rows of the grid that are drawn: down to the last one written or the cursor's, and
    /// all of them for a program that holds the alternate screen. The blank rows under the
    /// cursor are not drawn: the bars and status lines of the blocks are taller than a row, so
    /// the grid plus its furniture is taller than the view, and a view that keeps to its end
    /// would push the first rows (and the first bar) out under the strip for rows nobody wrote.
    fn shown_rows(&self) -> u16 {
        if self.life == Life::Running && self.screen.alternate() {
            return self.screen.size().1;
        }
        let written = self.screen.used_rows();
        if self.life == Life::Running {
            written.max(self.screen.cursor_position().0 + 1)
        } else {
            written
        }
    }

    /// Whether Penta draws the prompt's bar and character: the shell runs the native prompt
    /// script and nothing else holds the screen.
    fn native_prompt(&self) -> bool {
        self.screen.blocks().native && !self.screen.alternate()
    }

    /// How the shell is checked, in words for the header. Only the engine's own `Checked` is
    /// the checked look; starting and running are neutral, unchecked is the warning.
    fn check_status(&self) -> Option<(Check, String)> {
        if self.life != Life::Running {
            return None;
        }
        if let Some(Integration::Absent { reason }) = &self.integration {
            return Some((
                Check::Unchecked,
                crate::i18n::format("terminal.unchecked", &[("reason", &reason)]),
            ));
        }
        Some(check_of(self.checking.as_ref()?))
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
    #[cfg(test)]
    fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.screen.feed(bytes)
    }

    /// [`take_output`](Self::take_output) for what a program printed: the clipboard writes,
    /// links and notifications in it are taken out first, by the terminal's security settings,
    /// and handed back for the app to act on. The marks keep their places in what is left.
    fn take_program_output(
        &mut self,
        mut out: Output,
        clipboard: settings::terminal::ClipboardWritePolicy,
    ) -> (Vec<u8>, Vec<pty::TerminalOscEvent>) {
        let (kept, events) = osc::guard(&mut self.osc, &out.bytes, &mut out.marks, clipboard);
        out.bytes = kept;
        (self.take_output(out), events)
    }

    /// A batch of the reader's: who holds the terminal now, then the output with its marks.
    /// Returns the answers to send: only while a program holds the terminal (at the prompt
    /// nobody asked, and an answer would land on the shell's command line).
    fn take_output(&mut self, out: Output) -> Vec<u8> {
        if let Some(name) = out.program {
            self.foreground_process = name;
        }
        if let Some(checking) = out.checking {
            self.checking = Some(checking);
        }
        self.shell_in_foreground = out.shell_in_foreground;
        let mut marks = Vec::with_capacity(out.marks.len());
        for (at, event) in out.marks {
            match event {
                Event::Block(mark) => marks.push((at, mark)),
                Event::Integration(i) => self.integration = Some(i),
            }
        }
        let replies = self.screen.feed_marked(&out.bytes, marks);
        if self.shell_in_foreground == Some(true) {
            // The shell has the terminal again: what a program set up for itself and left on
            // (it crashed, or it was `cat` of a file that turned them on) is taken back.
            self.screen.end_program_modes();
        }
        if raw_mode(self) { replies } else { Vec::new() }
    }

    /// The command pasted before the shell opened, once the shell is at its prompt (input
    /// typed before the first prompt is thrown away by the hook).
    fn take_pending_paste(&mut self) -> Option<String> {
        let at_prompt = self.shell_in_foreground == Some(true)
            && matches!(
                self.checking,
                Some(Checking::Checked | Checking::Unchecked(Unchecked::NoHook))
            )
            && !self.screen.text().trim().is_empty();
        if at_prompt {
            self.pending_paste.take()
        } else {
            None
        }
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

/// How the strip above the screen looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    /// The hook is running and authenticated: what is typed is checked before the shell runs it.
    Checked,
    /// Nothing is claimed: the shell is starting or a command is running.
    Neutral,
    /// Lines are not checked, and why.
    Unchecked,
}

/// The strip for one phase of the engine.
fn check_of(phase: &Checking) -> (Check, String) {
    match phase {
        Checking::Starting => (Check::Neutral, crate::i18n::text("terminal.starting_shell")),
        Checking::Checked => (Check::Checked, crate::i18n::text("terminal.checked")),
        Checking::Running { program: Some(p) } => (
            Check::Neutral,
            crate::i18n::format("terminal.running_program", &[("program", &p)]),
        ),
        Checking::Running { program: None } => (
            Check::Neutral,
            crate::i18n::text("terminal.running_command"),
        ),
        Checking::Unchecked(u) => (
            Check::Unchecked,
            crate::i18n::format("terminal.unchecked", &[("reason", &unchecked_words(u))]),
        ),
    }
}

/// Why a shell is not checked, in a few words for the header.
fn unchecked_words(u: &Unchecked) -> String {
    match u {
        Unchecked::NoHook => crate::i18n::text("terminal.no_hook"),
        Unchecked::HookBypassed => crate::i18n::text("terminal.hook_bypassed"),
        Unchecked::NestedShell(n) => crate::i18n::format("terminal.nested_shell", &[("name", &n)]),
        Unchecked::Remote(n) => crate::i18n::format("terminal.remote_runs", &[("name", &n)]),
        Unchecked::Repl(n) => crate::i18n::format("terminal.repl_runs", &[("name", &n)]),
        Unchecked::FullScreen(n) => crate::i18n::format("terminal.has_keyboard", &[("name", &n)]),
        Unchecked::HookChanged | Unchecked::SourcedCode => u.to_string(),
    }
}

#[derive(Default)]
pub struct State {
    tabs: Vec<TerminalTab>,
    /// The session the current terminal pane shows.
    active_idx: usize,
    /// The terminal pane the keys, the header's actions and the commands go to: the focused
    /// one, else the one focused last.
    current: u32,
    /// The session each other terminal pane shows, by the pane's number.
    shown: BTreeMap<u32, String>,
    /// The number of the last shell's title in this workspace (`Shell 3`).
    next_shell_num: usize,
    /// A command the shell's hook is waiting on the operator's answer for.
    pending_approval: Option<Approval>,
    /// Why the last command sent to the terminal was refused, said in its foot until the next
    /// command or Escape.
    paste_blocked: Option<String>,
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

    /// The session terminal pane `pane` shows.
    fn tab_of(&self, pane: u32) -> Option<&TerminalTab> {
        if pane == self.current {
            self.active_tab()
        } else {
            self.shown.get(&pane).and_then(|sid| self.tab_by_id(sid))
        }
    }

    /// Makes terminal pane `pane` the current one. The pane that was current keeps its
    /// session; a pane that has none yet starts with none (`opened` gives it a shell).
    pub(crate) fn make_current(&mut self, pane: u32) {
        if pane == self.current {
            return;
        }
        if let Some(sid) = self.active_tab().map(|t| t.id.clone()) {
            self.shown.insert(self.current, sid);
        }
        self.current = pane;
        let at = self
            .shown
            .remove(&pane)
            .and_then(|sid| self.tabs.iter().position(|t| t.id == sid));
        // No session of its own: past the last one, so it shows none.
        self.active_idx = at.unwrap_or(self.tabs.len());
    }

    /// Shows the session at `index` in the current pane. Another pane that showed it takes
    /// the one this pane showed: a session is in one pane at a time, since each pane sizes
    /// the terminal it shows.
    fn show(&mut self, index: usize) {
        let Some(sid) = self.tabs.get(index).map(|t| t.id.clone()) else {
            return;
        };
        let before = self.active_tab().map(|t| t.id.clone());
        if let Some(other) = self
            .shown
            .iter()
            .find(|(_, shown)| **shown == sid)
            .map(|(pane, _)| *pane)
        {
            match before {
                Some(before) => self.shown.insert(other, before),
                None => self.shown.remove(&other),
            };
        }
        self.active_idx = index;
    }

    /// A session ended at `removed`: each pane keeps the session it showed, and the one
    /// that showed it takes a session no pane shows, else none.
    fn closed(&mut self, removed: &TerminalTab, at: usize) {
        self.shown.retain(|_, sid| *sid != removed.id);
        if at < self.active_idx {
            self.active_idx -= 1;
        } else if at == self.active_idx {
            // The session after the one that ended, else the one before it, as a pane alone
            // always had it; with other panes, one of those they do not show.
            let free = |i: usize| {
                self.tabs
                    .get(i)
                    .is_some_and(|t| !self.shown.values().any(|sid| *sid == t.id))
            };
            self.active_idx = if free(at) {
                at
            } else if at > 0 && free(at - 1) {
                at - 1
            } else {
                (0..self.tabs.len())
                    .find(|i| free(*i))
                    .unwrap_or(self.tabs.len())
            };
        }
    }

    /// The first session no terminal pane shows.
    fn unshown(&self) -> Option<usize> {
        self.tabs
            .iter()
            .enumerate()
            .position(|(i, t)| i != self.active_idx && !self.shown.values().any(|sid| *sid == t.id))
    }

    /// Terminal pane `pane` closed: its session stays open, for another pane to show.
    fn forget(&mut self, pane: u32) {
        if pane == self.current {
            // The first pane left takes the keys.
            let next = self.shown.keys().next().copied().unwrap_or(0);
            let sid = self.shown.remove(&next);
            self.current = next;
            // The pane that closed shows nothing now: its session is free.
            self.active_idx = self.tabs.len();
            self.active_idx = sid
                .and_then(|sid| self.tabs.iter().position(|t| t.id == sid))
                .or_else(|| self.unshown())
                .unwrap_or(self.tabs.len());
        } else {
            self.shown.remove(&pane);
        }
    }
}

/// Which terminal pane an element is in. The first pane's keys are the plain ones
/// (`terminal-console`); the others carry the pane's number (`terminal-2-console`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Of(pub u32);

impl Of {
    pub(crate) fn key(self, base: &str) -> String {
        match self.0 {
            0 => base.to_string(),
            n => base.replacen("terminal-", &format!("terminal-{}-", n + 1), 1),
        }
    }
}

// ---- Lifecycle & public cross-pane API ---------------------------------------------------

/// Terminal pane `pane` came into view: one that shows no session takes one no pane shows,
/// else a new shell.
pub fn opened(app: &mut App, _act: &mut Act, pane: u32) {
    if app.host.is_none() || app.terminal.tab_of(pane).is_some() {
        return;
    }
    let was = app.terminal.current;
    app.terminal.make_current(pane);
    match app.terminal.unshown() {
        Some(free) => app.terminal.active_idx = free,
        None => {
            spawn_new_shell(app);
        }
    }
    app.terminal.make_current(was);
}

/// Whether a terminal pane in view shows session `sid`.
pub(crate) fn in_view(app: &App, sid: &str) -> bool {
    app.shell.blocks().into_iter().any(|b| {
        b.kind == Pane::Terminal
            && app.shell.visible(b)
            && app.terminal.tab_of(b.instance).is_some_and(|t| t.id == sid)
    })
}

/// Keeps the terminal panes in step with the layout: a pane that closed lets go of its
/// session (which stays open), and the focused terminal pane is the current one.
pub fn sync(app: &mut App) {
    let open: Vec<u32> = app
        .shell
        .blocks()
        .into_iter()
        .filter(|b| b.kind == Pane::Terminal)
        .map(|b| b.instance)
        .collect();
    let st = &mut app.terminal;
    st.shown.retain(|pane, _| open.contains(pane));
    if !open.contains(&st.current) && !open.is_empty() {
        st.forget(st.current);
    }
    let focus = app.shell.active_tab().map(|t| t.focus);
    if let Some(focus) = focus.filter(|b| b.kind == Pane::Terminal) {
        app.terminal.make_current(focus.instance);
    }
}

/// Puts a command on the active shell's prompt for the operator to read and run (never run
/// here): Tools, Workflows and Guides call this.
///
/// The command must be one line without control characters (`validate_command_for_review`)
/// and not be denied by policy. It is pasted, not typed: Enter makes the shell's hook check
/// it, and ask the operator when the rules say to.
pub fn paste_command(app: &mut App, _act: &mut Act, cmd: &str) {
    app.terminal.paste_blocked = None;
    let safe_cmd = match validate_command_for_review(cmd) {
        Ok(valid) => valid.trim().to_string(),
        Err(err) => {
            refuse(app, app.format("terminal.paste_unsafe", &[("err", &err)]));
            return;
        }
    };
    if safe_cmd.is_empty() {
        app.toast(Tone::Warning, app.text("terminal.command_empty"));
        return;
    }

    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("terminal.no_workspace_open"));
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

/// Says why a command did not reach the prompt: a toast now, and a line that stays.
fn refuse(app: &mut App, why: String) {
    app.toast(Tone::Danger, why.clone());
    app.terminal.paste_blocked = Some(why);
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
        refuse(
            app,
            app.format("terminal.blocked_by_policy", &[("reason", &reason)]),
        );
        return;
    }

    app.open_pane(act, Pane::Terminal);
    let sid = ensure_active_tab(app);
    if app.terminal.tab_by_id(&sid).is_some_and(raw_mode) {
        app.toast(Tone::Warning, app.text("terminal.program_running"));
        return;
    }
    match app.terminal.tab_by_id_mut(&sid) {
        Some(tab) if tab.pty.is_none() => tab.pending_paste = Some(safe_cmd.clone()),
        _ => paste_to_pty(app, &sid, safe_cmd.clone(), Input::Keys),
    }
    // The activity feed and the Mentor Lens hear that a suggested command is waiting to be read.
    host.bus().publish_with_payload(
        Actor::Agent,
        EventKind::MentorExplanationReady,
        format!("Pasted command for review: {safe_cmd}"),
        serde_json::json!({ "command": safe_cmd, "auto_executed": false }),
    );
    let needs_approval = matches!(decision, PolicyDecision::RequireApproval { .. });
    app.toast(
        Tone::Neutral,
        app.text(if needs_approval {
            "terminal.at_prompt_ask"
        } else {
            "terminal.at_prompt_run"
        }),
    );
    act.focus(Of(app.terminal.current).key(input::INPUT_KEY));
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
        app.toast(Tone::Danger, app.text("terminal.workspace_not_open"));
        return String::new();
    };
    // A headless run told to replay recorded sessions opens those instead of a shell.
    if app.headless()
        && let Some(dir) = std::env::var_os("PENTA_TERMINAL_REPLAY")
    {
        return replay::open(app, std::path::Path::new(&dir));
    }
    app.terminal.next_shell_num += 1;
    let num = app.terminal.next_shell_num;
    let sid = format!("pty-{}", NEXT_SESSION.fetch_add(1, Ordering::Relaxed));
    let title = format!("Shell {num}");
    let wd = host.folder.display().to_string();
    let proxy_url = app.proxy_addr.as_ref().map(|a| format!("http://{a}"));

    // Settings › Terminal › Scrollback, for this terminal from its first line.
    let prefs = app.shell.terminal_prefs.clone();
    let scrollback = prefs.scrollback;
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
            spawn_pty_session_on_host(launching, sid_done.clone(), cols, rows, prefs, ui.clone())
                .await;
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
            app.toast(
                Tone::Danger,
                app.format(
                    "terminal.did_not_start",
                    &[("title", &title), ("err", &err)],
                ),
            );
        }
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
        evaluate_shell_command_with_policy(cmd, scope).strictest(gate)
    } else {
        gate
    };
    approval_gate::audit(store, cmd.to_string(), Some(&decision), actor);
    decision
}

fn close_tab(app: &mut App, idx: usize) {
    if idx >= app.terminal.tabs.len() {
        return;
    }
    let removed = app.terminal.tabs.remove(idx);
    app.terminal.closed(&removed, idx);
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

/// [`restart_tab`] for the session terminal pane `pane` shows.
fn restart_session(app: &mut App, pane: u32, sid: &str) {
    app.terminal.make_current(pane);
    if let Some(idx) = app.terminal.tabs.iter().position(|t| t.id == sid) {
        restart_tab(app, idx);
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

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`): one per shell session, when there is more than
/// one.
pub fn subtabs(app: &App, pane: u32) -> Vec<ui::SubTab> {
    let tabs = &app.terminal.tabs;
    if tabs.len() < 2 {
        return Vec::new();
    }
    let shown = app.terminal.tab_of(pane).map(|t| t.id.as_str());
    let of = Of(pane);
    tabs.iter()
        .enumerate()
        .map(|(i, tab)| ui::SubTab {
            key: of.key(&format!("terminal-session:{i}")),
            label: match tab.life {
                Life::Exited | Life::Failed(_) => {
                    app.format("terminal.tab_exited", &[("title", &tab.title)])
                }
                Life::Starting | Life::Running => tab.title.clone(),
            },
            count: None,
            active: shown == Some(tab.id.as_str()),
        })
        .collect()
}

/// The sub-tab at `index` of terminal pane `pane`'s header was chosen.
pub fn select_section(app: &mut App, pane: u32, index: usize) {
    app.terminal.make_current(pane);
    app.terminal.show(index);
}

/// The island header's tools (`panes::header_actions`): the previous and next prompt, New
/// session, Clear and Close. A tool acts on its own pane's session, whichever pane had the
/// keys.
pub fn header_tools(app: &App, pane: u32) -> ui::HeaderTools<App> {
    let st = &app.terminal;
    let of = Of(pane);
    let can_add = st.tabs.len() < MAX_PTY_SESSIONS && app.host.is_some();
    let active = st.tab_of(pane);
    let has_tab = active.is_some();
    // At the prompt Clear works whatever a program left on the screen; while a program holds
    // a full screen there is no scrollback to clear.
    let can_clear = active.is_some_and(|t| !(raw_mode(t) && t.screen.alternate()));
    let jumps = active.is_some_and(|t| !t.screen.alternate() && t.screen.blocks().list().len() > 1);
    ui::header_tools(&of.key("terminal-toolbar"))
        .tool(
            &of.key("terminal-prompt-previous"),
            &app.text("terminal.previous_prompt"),
            Builtin::ChevronUp,
            !jumps,
            move |app: &mut App, act: &mut Act| {
                app.terminal.make_current(pane);
                actions::jump_prompt(app, act, false);
            },
        )
        .tool(
            &of.key("terminal-prompt-next"),
            &app.text("terminal.next_prompt"),
            Builtin::ChevronDown,
            !jumps,
            move |app: &mut App, act: &mut Act| {
                app.terminal.make_current(pane);
                actions::jump_prompt(app, act, true);
            },
        )
        .tool(
            &of.key("terminal-new-shell"),
            &app.text("terminal.new_shell"),
            Builtin::Plus,
            !can_add,
            move |app: &mut App, _| {
                app.terminal.make_current(pane);
                spawn_new_shell(app);
            },
        )
        .tool(
            &of.key("terminal-clear"),
            &app.text("terminal.clear"),
            Builtin::CircleMinus,
            !can_clear,
            move |app: &mut App, _| {
                app.terminal.make_current(pane);
                clear_active_tab(app);
            },
        )
        .tool(
            &of.key("terminal-close-tab"),
            &app.text("terminal.close_shell"),
            Builtin::Close,
            !has_tab,
            move |app: &mut App, _| {
                app.terminal.make_current(pane);
                close_tab(app, app.terminal.active_idx);
            },
        )
}

pub fn view(app: &App, cx: &Cx, pane: u32) -> El<App> {
    let t = cx.theme();
    let of = Of(pane);
    let root = col()
        .key(of.key("terminal-root"))
        .w_full()
        .h_full()
        .fill(ui::color::well(t));
    let Some(tab) = app.terminal.tab_of(pane) else {
        let action = app.host.is_some().then(|| {
            ui::button(
                cx,
                &of.key("terminal-empty-new"),
                &app.text("terminal.new_shell"),
                Kind::Primary,
            )
            .icon(Builtin::Plus)
            .on_press(move |app: &mut App, _| {
                app.terminal.make_current(pane);
                spawn_new_shell(app);
            })
            .build(cx)
        });
        return root.child(ui::empty_state(
            cx,
            &of.key("terminal-empty"),
            &app.text("terminal.no_shell"),
            Some(&app.text(if app.host.is_some() {
                "terminal.shell_opens"
            } else {
                "terminal.open_workspace"
            })),
            action,
        ));
    };

    let mut root = root;
    if let Some((check, words)) = tab.check_status() {
        root = root.child(check_strip(cx, of, check, words));
    }
    if let Some(pending) = app
        .terminal
        .pending_approval
        .as_ref()
        .filter(|p| p.session_id == tab.id)
    {
        let (no, yes) = (pending.answer.clone(), pending.answer.clone());
        // The whole command, as the shell will get it, wrapped and selectable.
        let tk = Tokens::of(cx.theme());
        let command =
            weft::rich([weft::span(pending.command.clone()).color(cx.theme().colors.text_body)])
                .family(weft::Family::Mono)
                .font_size(tk.text.label.size)
                .key(of.key("terminal-approval-command"))
                .w_full()
                .shrink(0.0)
                .selectable();
        root = root.child(question(
            cx,
            of,
            &pending.reason,
            command,
            [
                ui::button(
                    cx,
                    &of.key("terminal-approval-cancel"),
                    cx.text("terminal.do_not_run"),
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| {
                    let _ = no.send(false);
                    app.terminal.pending_approval = None;
                })
                .build(cx),
                ui::button(
                    cx,
                    &of.key("terminal-approval-confirm"),
                    cx.text("terminal.run_it"),
                    Kind::Primary,
                )
                .on_press(move |app: &mut App, _| {
                    let _ = yes.send(true);
                    app.terminal.pending_approval = None;
                })
                .build(cx),
            ],
        ));
    }
    let blocked = app
        .terminal
        .paste_blocked
        .as_ref()
        .filter(|_| pane == app.terminal.current)
        .map(|why| blocked_line(cx, of, why));
    let sid = tab.id.clone();
    let delta = app.shell.appearance.terminal_text;
    match &tab.life {
        Life::Starting => root.child(ui::loading_state(
            cx,
            &of.key("terminal-starting"),
            &cx.format("terminal.starting", &[("title", &tab.title)]),
        )),
        Life::Failed(err) => root.child(ui::error_state(
            cx,
            &of.key("terminal-error"),
            &cx.format(
                "terminal.did_not_start",
                &[("title", &tab.title), ("err", &err)],
            ),
            move |app, _| restart_session(app, pane, &sid),
        )),
        Life::Running => root
            .child(view::build_console(cx, app, of, tab, delta))
            .children(active_lens_panel(app, cx, of, tab))
            .children(blocked),
        Life::Exited => root
            .on_key_with(move |app, act, ev: &weft::KeyEvent| {
                if ev.key.eq_ignore_ascii_case("escape") {
                    return app.terminal.paste_blocked.take().is_some();
                }
                let copy = ev.mods.cmd
                    && ev.mods.shift
                    && !ev.mods.ctrl
                    && !ev.mods.alt
                    && ev.key.eq_ignore_ascii_case("c");
                if copy {
                    app.terminal.make_current(pane);
                    actions::copy_active_output(app, act);
                }
                copy
            })
            .child(view::build_console(cx, app, of, tab, delta))
            .children(active_lens_panel(app, cx, of, tab))
            .children(blocked)
            .child(exited_strip(cx, of, tab)),
    }
}

/// If the latest completed command block matches an enabled Security Command Lens
/// (`nmap`, `httpx`, `nuclei`, `ffuf`, `dig`, `curl`, `openssl`, `git`, `jq`, `ss`/`lsof`),
/// render its bounded [`protocol::UiNode`] natively beneath the terminal stream.
fn active_lens_panel(app: &App, cx: &Cx, of: Of, tab: &TerminalTab) -> Option<El<App>> {
    if !app.shell.terminal_security_prefs.command_lenses_enabled {
        return None;
    }
    let block = tab
        .screen
        .blocks()
        .list()
        .iter()
        .rev()
        .find(|b| b.finished())?;
    let cmd = block.command.as_deref()?;
    let stdout = actions::output_text(tab, block.id)?;
    let frame = plugins::lenses::evaluate_builtin_lens(
        block.id,
        cmd,
        &stdout,
        &app.shell.terminal_security_prefs,
    )?;
    let view_node = frame.view?;
    Some(
        col()
            .key(of.key(&format!("terminal-lens-{}", frame.lens_id)))
            .w_full()
            .max_h(220.0)
            .pad_xy(Tokens::of(cx.theme()).inset, space::XS)
            .child(ui::plugin_view::render_ui_node(&view_node, cx)),
    )
}

/// The line under the island header that says whether what is typed here is checked: said
/// plainly, in the warning colour when it is not.
fn check_strip(cx: &Cx, of: Of, check: Check, words: String) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (icon, color) = match check {
        Check::Checked => (Builtin::Shield, t.colors.text_muted),
        Check::Neutral => (Builtin::Info, t.colors.text_muted),
        Check::Unchecked => (Builtin::Warning, t.colors.warning),
    };
    row()
        .key(of.key("terminal-checking"))
        .role(Role::Status)
        .label(words.clone())
        .tooltip(cx.text("terminal.check_limits"))
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(weft::icon(icon).size(tk.icon).color(color).el())
        .child(role::caption(t, words).color(color).min_w(0.0))
}

/// Why the last command sent to the terminal did not reach its prompt.
fn blocked_line(cx: &Cx, of: Of, why: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(of.key("terminal-paste-blocked"))
        .role(Role::Alert)
        .label(why)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::XS)
        .child(
            role::caption(t, why)
                .color(t.colors.danger)
                .max_lines(3)
                .min_w(0.0),
        )
}

/// The policy's question over the console: why it asks, the whole command, and the two
/// answers, with a line under it. Plain words on the pane, not a box.
fn question(cx: &Cx, of: Of, reason: &str, command: El<App>, answers: [El<App>; 2]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(of.key("terminal-approval"))
        .role(Role::Alert)
        .label(cx.format("terminal.needs_approval_why", &[("reason", &reason)]))
        .w_full()
        .shrink(0.0)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(space::SM)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(
                            weft::icon(Builtin::Shield)
                                .size(tk.icon)
                                .color(t.colors.warning)
                                .el(),
                        )
                        .child(role::body_strong(t, cx.text("terminal.needs_approval"))),
                )
                .child(role::caption(t, reason.to_string()))
                .child(command)
                .child(row().w_full().gap(tk.gap).children(answers)),
        )
        .child(ui::divider(t))
}

/// Under the last screen of a shell that ended: what happened, with Restart right after the
/// words (the far end of the strip is where toasts stack).
fn exited_strip(cx: &Cx, of: Of, tab: &TerminalTab) -> El<App> {
    let pane = of.0;
    let sid = tab.id.clone();
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(of.key("terminal-exited"))
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::body(
                t,
                cx.format("terminal.exited_line", &[("title", &tab.title)]),
            )
            .min_w(0.0),
        )
        .child(
            ui::button(
                cx,
                &of.key(input::RESTART_KEY),
                cx.text("terminal.restart_here"),
                Kind::Quiet,
            )
            .icon(Builtin::RotateCcw)
            .on_press(move |app, _| restart_session(app, pane, &sid))
            .build(cx),
        )
}

/// The active session's scrollback and screen as text, built when called, for find. Line `i`
/// of it is the row `i` after the first one the terminal still holds (`reveal_row`).
pub(crate) fn find_output(app: &App) -> Option<impl Fn() -> String + '_> {
    let tab = app.terminal.tab_of(crate::shell::find::instance(app))?;
    Some(move || tab.screen.text())
}

// ---- Unit tests --------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[test]
    fn the_strip_claims_a_check_only_for_the_engines_checked_phase() {
        use super::{Check, check_of};
        use pty::{Checking, Unchecked};
        let looks = |p: Checking| check_of(&p);
        assert_eq!(looks(Checking::Checked).0, Check::Checked);
        assert!(
            looks(Checking::Checked)
                .1
                .starts_with("Lines you type are checked against the policy")
        );
        assert_eq!(looks(Checking::Starting).0, Check::Neutral);
        assert_eq!(looks(Checking::Running { program: None }).0, Check::Neutral);
        let (look, words) = looks(Checking::Running {
            program: Some("make".into()),
        });
        assert_eq!((look, words.as_str()), (Check::Neutral, "Running make"));
        for u in [
            Unchecked::NoHook,
            Unchecked::HookBypassed,
            Unchecked::HookChanged,
            Unchecked::SourcedCode,
            Unchecked::NestedShell("bash".into()),
            Unchecked::Remote("ssh".into()),
            Unchecked::Repl("python".into()),
            Unchecked::FullScreen("less".into()),
        ] {
            let (look, words) = looks(Checking::Unchecked(u));
            assert_eq!(look, Check::Unchecked);
            assert!(words.starts_with("Unchecked: "), "{words}");
        }
    }

    use super::paint::{ansi_palette, xterm_256};
    use super::screen::{Ink, SCROLLBACK_ROWS, Style, line_text};
    use super::*;
    use domain::{ApprovalRuleRecord, EventBus, WorkspaceStore};
    use pty::{PtyConfig, PtySession};
    use weft::{Color, ColorExt};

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
            ..Output::default()
        }
    }

    #[test]
    fn what_a_program_asks_of_the_app_is_kept_off_the_screen_and_handed_over() {
        use settings::terminal::ClipboardWritePolicy;
        let mut tab = running_tab(40, 6);
        // The clipboard write is cut by the end of the first batch.
        let (_, events) = tab.take_program_output(
            output(b"one\x1b]52;c;aGVs", Some(false)),
            ClipboardWritePolicy::Ask,
        );
        assert!(events.is_empty());
        let (_, events) = tab.take_program_output(
            output(b"bG8=\x07two\x1b]9;done\x07", Some(false)),
            ClipboardWritePolicy::Ask,
        );
        assert_eq!(row_text(&tab, 0), "onetwo");
        assert!(matches!(
            events.as_slice(),
            [
                pty::TerminalOscEvent::Osc52Clipboard { payload_b64, .. },
                pty::TerminalOscEvent::OscNotification { body, .. },
            ] if payload_b64 == "aGVsbG8=" && body == "done"
        ));
    }

    fn sessions(ids: &[&str]) -> State {
        State {
            tabs: ids
                .iter()
                .map(|id| {
                    TerminalTab::new(
                        (*id).into(),
                        (*id).into(),
                        "/tmp".into(),
                        None,
                        SCROLLBACK_ROWS,
                    )
                })
                .collect(),
            ..State::default()
        }
    }

    fn shown(st: &State, pane: u32) -> Option<&str> {
        st.tab_of(pane).map(|t| t.id.as_str())
    }

    #[test]
    fn each_terminal_pane_keeps_its_own_session() {
        let mut st = sessions(&["a", "b", "c"]);
        assert_eq!(shown(&st, 0), Some("a"));
        // A pane that has no session yet shows none until it is given one.
        st.make_current(1);
        assert_eq!((shown(&st, 0), shown(&st, 1)), (Some("a"), None));
        st.show(1);
        assert_eq!((shown(&st, 0), shown(&st, 1)), (Some("a"), Some("b")));
        // The keys go back to the first pane: both keep what they showed.
        st.make_current(0);
        assert_eq!((shown(&st, 0), shown(&st, 1)), (Some("a"), Some("b")));
        // Choosing the session the other pane shows swaps the two.
        st.show(1);
        assert_eq!((shown(&st, 0), shown(&st, 1)), (Some("b"), Some("a")));
        // One no pane shows is just shown.
        st.show(2);
        assert_eq!((shown(&st, 0), shown(&st, 1)), (Some("c"), Some("a")));
        assert_eq!(st.unshown(), Some(1));
    }

    #[test]
    fn a_session_that_ends_leaves_the_other_panes_theirs() {
        let mut st = sessions(&["a", "b", "c"]);
        st.make_current(1);
        st.show(2);
        st.make_current(0);
        // Pane 0 shows a, pane 1 shows c. Session a ends: pane 0 takes b, the one no pane shows.
        let removed = st.tabs.remove(0);
        st.closed(&removed, 0);
        assert_eq!((shown(&st, 0), shown(&st, 1)), (Some("b"), Some("c")));
        // Session b ends: only c is left and pane 1 shows it, so pane 0 shows none.
        let removed = st.tabs.remove(0);
        st.closed(&removed, 0);
        assert_eq!((shown(&st, 0), shown(&st, 1)), (None, Some("c")));
        // Session c ends in the other pane.
        let removed = st.tabs.remove(0);
        st.closed(&removed, 0);
        assert_eq!((shown(&st, 0), shown(&st, 1)), (None, None));
    }

    #[test]
    fn a_pane_alone_goes_to_the_next_session_when_its_own_ends() {
        let mut st = sessions(&["a", "b", "c"]);
        st.show(1);
        let removed = st.tabs.remove(1);
        st.closed(&removed, 1);
        assert_eq!(shown(&st, 0), Some("c"));
        let removed = st.tabs.remove(1);
        st.closed(&removed, 1);
        assert_eq!(shown(&st, 0), Some("a"));
    }

    #[test]
    fn a_terminal_pane_that_closes_leaves_its_session_for_another() {
        let mut st = sessions(&["a", "b"]);
        st.make_current(1);
        st.show(1);
        // The pane with the keys closes: the first pane takes them and keeps its session.
        st.forget(1);
        assert_eq!(st.current, 0);
        assert_eq!(shown(&st, 0), Some("a"));
        assert_eq!(st.unshown(), Some(1), "b is open and in no pane");
        // The keys' pane keys are the plain ones; another pane's carry its number.
        assert_eq!(Of(0).key("terminal-console"), "terminal-console");
        assert_eq!(Of(1).key("terminal-console"), "terminal-2-console");
        assert_eq!(
            Of(2).key(input::INPUT_KEY),
            "terminal-3-console:input:input"
        );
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
        // Narrower and shorter: lines flow over more rows, none is cut, the cursor stays on
        // the last one.
        tab.request_resize((8, 3));
        check(&tab);
        assert_eq!(row_text(&tab, 2), "XXXX");
        // Wider and taller again: the lines are whole again, the rest is blank.
        tab.request_resize((30, 8));
        check(&tab);
        let rows: Vec<String> = (0..8).map(|r| row_text(&tab, r)).collect();
        assert_eq!(rows, [&full[..], &full, &full, &full, &full, &full, "", ""],);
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
        // Clearing forgets it; `CSI 3 J` from a program does not, it moves the screen up into it.
        tab.screen.clear_history();
        assert_eq!(tab.screen.history_len(), 0);
        tab.feed(b"a\r\nb\r\nc\r\nd\r\ne\r\nf\r\n");
        assert!(tab.screen.history_len() > 0);
        let kept = tab.screen.history_len();
        tab.feed(b"\x1b[3J");
        assert!(tab.screen.history_len() >= kept);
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
        // The shell starts on an empty home: it reads and writes nothing of the developer's.
        let home = tempfile::tempdir().expect("scratch home");
        let cfg = PtyConfig {
            scratch_home: Some(home.path().to_path_buf()),
            ..PtyConfig::for_workspace(std::env::temp_dir(), None)
        };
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

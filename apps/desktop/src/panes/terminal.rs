//! Native PTY Terminal pane powered by `penta-pty` and `weft::kit::terminal`.
//!
//! Manages up to `MAX_PTY_SESSIONS` (16) live OS shell sessions stored in `host.pty_sessions`
//! with bounded 128 KiB scrollback per session, streaming UTF-8 + ANSI decoding into clean
//! `TerminalModel` transcript lines, pre-execution policy gating via `approval_gate::gate_command`,
//! and safe command pasting for operator review via `paste_command`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use penta_policy::PolicyDecision;
use penta_pty::{PtyConfig, PtySession, Utf8Stream, validate_command_for_review};
use weft::kit::{Banner, MenuOption, TerminalLine, TerminalModel, Tone};
use weft::{
    Act, Align, Builtin, Cx, El, Family, KeyEvent, Proxy, Role, ScrollState, col, row, text,
};

use crate::App;
use crate::backend::approval_gate;
use crate::host::{Host, PtyEntry};
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space, text as role};

/// Maximum concurrent live PTY sessions per workspace.
pub const MAX_PTY_SESSIONS: usize = 16;
/// Hard scrollback cap per session (128 KiB).
pub const MAX_PTY_SCROLLBACK_BYTES: usize = 128 * 1024;
/// Hard cap for a single write to a PTY stdin handle.
const MAX_PTY_WRITE_BYTES: usize = 64 * 1024;
/// Maximum transcript lines kept in memory per tab so UI rendering stays fast.
const MAX_TRANSCRIPT_LINES: usize = 1_500;
/// The grid a shell is started with, before its transcript has been laid out.
const INITIAL_PTY_GRID: (u16, u16) = (120, 36);
/// The smallest grid a PTY accepts (`PtyConfig` clamps spawns to the same floor).
const MIN_PTY_GRID: (u16, u16) = (20, 6);

// ---- ANSI escape stripper & streaming line buffer ----------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum AnsiState {
    #[default]
    Normal,
    Esc,
    Csi,
    Osc,
    OscEsc,
    Charset,
}

/// Incremental ANSI escape stripper and terminal line buffer.
/// Handles escape sequences split across arbitrary UTF-8 chunk boundaries, `\r\n`,
/// bare `\r` (progress bar / prompt overwrite), and `\x08` backspace.
#[derive(Debug, Clone, Default)]
pub struct AnsiLineBuffer {
    state: AnsiState,
    pending: String,
}

impl AnsiLineBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a decoded UTF-8 chunk and return any completed clean lines.
    pub fn push_str(&mut self, chunk: &str) -> Vec<String> {
        let mut completed = Vec::new();
        for ch in chunk.chars() {
            match self.state {
                AnsiState::Normal => match ch {
                    '\x1b' => self.state = AnsiState::Esc,
                    '\n' => {
                        let line = std::mem::take(&mut self.pending);
                        completed.push(line);
                    }
                    '\r' => {
                        // Overwrite current pending line on CR (CRLF will emit on following LF
                        // only if non-empty, or keep CR semantics clean).
                        if !self.pending.is_empty() {
                            // Keep pending until LF arrives if it is a CRLF sequence; we mark
                            // by trimming trailing \r in flush/next char? Better: treat \r as
                            // line-start only when followed by non-\n text, handled cleanly below.
                            self.pending.push('\r');
                        }
                    }
                    '\x08' | '\x7f' => {
                        self.resolve_pending_cr();
                        self.pending.pop();
                    }
                    '\t' => {
                        self.resolve_pending_cr();
                        self.pending.push_str("    ");
                    }
                    c if c.is_control() || c == '\u{feff}' => {}
                    c => {
                        self.resolve_pending_cr();
                        self.pending.push(c);
                    }
                },
                AnsiState::Esc => match ch {
                    '[' => self.state = AnsiState::Csi,
                    ']' => self.state = AnsiState::Osc,
                    '(' | ')' | '*' | '+' => self.state = AnsiState::Charset,
                    _ => self.state = AnsiState::Normal,
                },
                AnsiState::Csi => {
                    if ('@'..='~').contains(&ch) {
                        self.state = AnsiState::Normal;
                    }
                }
                AnsiState::Osc => match ch {
                    '\x07' => self.state = AnsiState::Normal,
                    '\x1b' => self.state = AnsiState::OscEsc,
                    _ => {}
                },
                AnsiState::OscEsc => {
                    if ch == '\\' {
                        self.state = AnsiState::Normal;
                    } else if ch != '\x1b' {
                        self.state = AnsiState::Osc;
                    }
                }
                AnsiState::Charset => {
                    self.state = AnsiState::Normal;
                }
            }
        }
        // Clean trailing bare '\r' on emitted lines (from \r\n).
        for line in &mut completed {
            if line.ends_with('\r') {
                line.pop();
            }
        }
        completed
    }

    fn resolve_pending_cr(&mut self) {
        if self.pending.ends_with('\r') {
            self.pending.clear();
        }
    }

    /// Current unfinished line (e.g. an interactive shell prompt) stripped of trailing `\r`.
    pub fn current_line(&self) -> &str {
        self.pending.trim_end_matches('\r')
    }

    /// Clear buffered state and pending partial line.
    pub fn clear(&mut self) {
        self.state = AnsiState::Normal;
        self.pending.clear();
    }
}

/// Append raw PTY bytes to a bounded scrollback buffer capped at `MAX_PTY_SCROLLBACK_BYTES`.
pub fn append_bounded_scrollback(buf: &mut Vec<u8>, chunk: &[u8]) {
    if chunk.len() >= MAX_PTY_SCROLLBACK_BYTES {
        buf.clear();
        buf.extend_from_slice(&chunk[chunk.len() - MAX_PTY_SCROLLBACK_BYTES..]);
        return;
    }
    buf.extend_from_slice(chunk);
    if buf.len() > MAX_PTY_SCROLLBACK_BYTES {
        let excess = buf.len() - MAX_PTY_SCROLLBACK_BYTES;
        buf.drain(..excess);
    }
}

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

/// The PTY grid (columns, rows) that fills a transcript view of `view_w` x `view_h` px, given
/// the mono cell (`cell_w` x `line_h`) and the view's padding on each side.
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

fn push_line_bounded(model: &mut TerminalModel, mut line: TerminalLine) {
    line.text = ui::text::sanitize_display(line.text);
    if model.lines().len() >= MAX_TRANSCRIPT_LINES {
        let kept: Vec<TerminalLine> = model
            .lines()
            .iter()
            .skip(model.lines().len() + 1 - MAX_TRANSCRIPT_LINES)
            .cloned()
            .collect();
        let saved_input = model.input().to_string();
        *model = TerminalModel::with_lines(kept);
        model.set_input(saved_input);
    }
    model.push(line);
}

// ---- Pane state --------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PendingCommand {
    session_id: String,
    command: String,
    reason: String,
    /// `true` when approving should immediately execute (`\n`), `false` when pasting for review.
    execute: bool,
}

#[derive(Clone, Debug)]
pub struct TerminalTab {
    pub id: String,
    pub title: String,
    pub model: TerminalModel,
    pub buffer: AnsiLineBuffer,
    pub running: bool,
    pub exited: bool,
    pub proxy_url: Option<String>,
    pub working_dir: String,
    pub foreground_process: Option<String>,
    pub shell_in_foreground: Option<bool>,
    pub raw_input: String,
    pub pending_paste: Option<String>,
    /// The (columns, rows) the PTY was last told it has.
    pty_grid: (u16, u16),
    /// The ticket of the newest resize request. Resize tasks race on the runtime; one that
    /// finds a newer ticket under the session lock leaves the PTY to the newer request.
    resize_seq: Arc<AtomicU64>,
}

impl TerminalTab {
    fn new(id: String, title: String, working_dir: String, proxy_url: Option<String>) -> Self {
        let mut model = TerminalModel::new();
        model.push(TerminalLine::toned(
            Tone::Accent,
            ui::text::sanitize_display(format!("Starting {title} in {working_dir}…")),
        ));
        Self {
            id,
            title,
            model,
            buffer: AnsiLineBuffer::new(),
            running: false,
            exited: false,
            proxy_url,
            working_dir,
            foreground_process: None,
            shell_in_foreground: Some(true),
            raw_input: String::new(),
            pending_paste: None,
            pty_grid: INITIAL_PTY_GRID,
            resize_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Records `grid` as the PTY's size. Returns the request's ticket and the grid it
    /// replaces, or `None` when there is nothing to tell the PTY.
    fn request_resize(&mut self, grid: (u16, u16)) -> Option<(u64, (u16, u16))> {
        if !self.running || self.pty_grid == grid {
            return None;
        }
        let prev = std::mem::replace(&mut self.pty_grid, grid);
        Some((self.resize_seq.fetch_add(1, Ordering::SeqCst) + 1, prev))
    }

    /// Resize `seq` failed. Unless a newer request replaced it, the PTY never got that grid:
    /// record the one before so the next layout asks again.
    fn resize_failed(&mut self, seq: u64, prev: (u16, u16)) {
        if self.resize_seq.load(Ordering::SeqCst) == seq {
            self.pty_grid = prev;
        }
    }

    fn transcript_text(&self) -> String {
        let mut out = String::new();
        for line in self.model.lines() {
            if line.is_command {
                out.push_str("$ ");
            }
            out.push_str(&line.text);
            out.push('\n');
        }
        let partial = self.buffer.current_line();
        if !partial.is_empty() {
            out.push_str(partial);
            out.push('\n');
        }
        out
    }
}

pub struct State {
    tabs: Vec<TerminalTab>,
    active_idx: usize,
    next_shell_num: usize,
    pending_approval: Option<PendingCommand>,
    blocked_banner: Option<String>,
    fallback_model: TerminalModel,
}

impl Default for State {
    fn default() -> Self {
        Self {
            tabs: Vec::new(),
            active_idx: 0,
            next_shell_num: 1,
            pending_approval: None,
            blocked_banner: None,
            fallback_model: TerminalModel::new(),
        }
    }
}

impl State {
    fn active_tab(&self) -> Option<&TerminalTab> {
        self.tabs.get(self.active_idx)
    }

    fn active_tab_mut(&mut self) -> Option<&mut TerminalTab> {
        self.tabs.get_mut(self.active_idx)
    }

    fn tab_by_id_mut(&mut self, id: &str) -> Option<&mut TerminalTab> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }
}

fn active_model_mut(app: &mut App) -> &mut TerminalModel {
    let idx = app.terminal.active_idx;
    if let Some(tab) = app.terminal.tabs.get_mut(idx) {
        &mut tab.model
    } else {
        &mut app.terminal.fallback_model
    }
}

// ---- Lifecycle & public cross-pane API ---------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.terminal.tabs.is_empty() && app.host.is_some() {
        spawn_new_shell(app, None);
    }
}

/// Safely paste a command into the active PTY session for operator review (never auto-executed).
///
/// Validates single-line / control-character safety via `validate_command_for_review` and gates
/// through `approval_gate::gate_command`. Tools, Workflows, and Guides call this entrypoint.
pub fn paste_command(app: &mut App, act: &mut Act, cmd: &str) {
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

    let decision = approval_gate::gate_command(&host.store, &safe_cmd, "operator");
    match decision {
        PolicyDecision::Deny { reason } => {
            let msg = format!("Blocked by policy: {reason}");
            app.terminal.blocked_banner = Some(msg.clone());
            app.terminal.pending_approval = None;
            app.toast(Tone::Danger, msg);
            return;
        }
        PolicyDecision::RequireApproval { reason } => {
            app.open_pane(act, Pane::Terminal);
            let sid = ensure_active_tab(app, None);
            if let Some(tab) = app.terminal.tab_by_id_mut(&sid) {
                tab.model.set_input(safe_cmd.clone());
                push_line_bounded(
                    &mut tab.model,
                    TerminalLine::toned(
                        Tone::Warning,
                        format!("[review required] {reason} — inspect command before running."),
                    ),
                );
            }
            app.terminal.blocked_banner = None;
            app.terminal.pending_approval = Some(PendingCommand {
                session_id: sid,
                command: safe_cmd,
                reason,
                execute: false,
            });
            app.toast(
                Tone::Warning,
                "Command needs approval before pasting into shell.",
            );
            return;
        }
        PolicyDecision::Allow => {}
    }

    app.terminal.blocked_banner = None;
    app.terminal.pending_approval = None;
    app.open_pane(act, Pane::Terminal);

    if app.terminal.tabs.is_empty() {
        spawn_new_shell(app, Some(safe_cmd));
        return;
    }

    let sid = match app.terminal.active_tab_mut() {
        Some(tab) => {
            tab.model.set_input(safe_cmd.clone());
            if !tab.running {
                tab.pending_paste = Some(safe_cmd.clone());
                app.toast(
                    Tone::Neutral,
                    "Queued command for review in Terminal input.",
                );
                return;
            }
            tab.id.clone()
        }
        None => return,
    };

    paste_into_running_pty(app, &sid, safe_cmd);
}

fn ensure_active_tab(app: &mut App, initial_paste: Option<String>) -> String {
    if let Some(tab) = app.terminal.active_tab() {
        return tab.id.clone();
    }
    spawn_new_shell(app, initial_paste)
}

fn spawn_new_shell(app: &mut App, initial_paste: Option<String>) -> String {
    if let Err(err) = validate_session_capacity(app.terminal.tabs.len()) {
        app.toast(Tone::Warning, err);
        return app
            .terminal
            .active_tab()
            .map(|t| t.id.clone())
            .unwrap_or_default();
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return String::new();
    };
    let num = app.terminal.next_shell_num;
    app.terminal.next_shell_num += 1;
    let sid = format!("shell-{num}");
    let title = format!("Shell {num}");
    let wd = host.folder.display().to_string();
    let proxy_url = app.proxy_addr.as_ref().map(|a| format!("http://{a}"));

    let mut tab = TerminalTab::new(sid.clone(), title, wd, proxy_url.clone());
    if let Some(ref paste) = initial_paste {
        tab.model.set_input(paste.clone());
        tab.pending_paste = Some(paste.clone());
    }
    app.terminal.tabs.push(tab);
    app.terminal.active_idx = app.terminal.tabs.len().saturating_sub(1);

    let ui_proxy = app.ui.clone();
    let sid_spawn = sid.clone();
    let sid_err = sid.clone();
    let host_spawn = Arc::clone(&host);
    app.spawn(
        async move {
            let (cols, rows) = INITIAL_PTY_GRID;
            spawn_pty_session_on_host(host_spawn, sid_spawn, cols, rows, ui_proxy).await
        },
        move |app, _act, res| match res {
            Ok((spawned_sid, effective_proxy)) => {
                let maybe_paste = if let Some(tab) = app.terminal.tab_by_id_mut(&spawned_sid) {
                    tab.running = true;
                    tab.exited = false;
                    tab.proxy_url = effective_proxy.clone();
                    push_line_bounded(
                        &mut tab.model,
                        TerminalLine::toned(
                            Tone::Success,
                            match effective_proxy {
                                Some(ref p) => {
                                    format!("Shell ready (HTTP_PROXY={p}). Type a command below.")
                                }
                                None => {
                                    "Shell ready (direct network; proxy off). Type a command below."
                                        .to_string()
                                }
                            },
                        ),
                    );
                    tab.pending_paste.take()
                } else {
                    None
                };
                if let Some(cmd) = maybe_paste {
                    paste_into_running_pty(app, &spawned_sid, cmd);
                }
            }
            Err(err) => {
                if let Some(tab) = app.terminal.tab_by_id_mut(&sid_err) {
                    tab.running = false;
                    tab.exited = true;
                    push_line_bounded(
                        &mut tab.model,
                        TerminalLine::toned(Tone::Danger, format!("Failed to start shell: {err}")),
                    );
                }
                app.toast(Tone::Danger, format!("Terminal failed to start: {err}"));
            }
        },
    );
    sid
}

async fn spawn_pty_session_on_host(
    host: Arc<Host>,
    sid: String,
    cols: u16,
    rows: u16,
    ui: Option<Proxy<App>>,
) -> Result<(String, Option<String>), String> {
    {
        let sessions = host.pty_sessions.lock().await;
        if sessions.contains_key(&sid) {
            let proxy_url = host
                .proxy
                .lock()
                .await
                .as_ref()
                .map(|p| format!("http://{}", p.addr));
            return Ok((sid, proxy_url));
        }
        validate_session_capacity(sessions.len())?;
    }

    let proxy_url = host
        .proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    let mut cfg = PtyConfig::for_workspace(host.folder.clone(), proxy_url.clone());
    cfg.cols = cols.max(MIN_PTY_GRID.0);
    cfg.rows = rows.max(MIN_PTY_GRID.1);
    // Settings › Terminal › Shell.
    crate::panes::settings::terminal_launch(&host.store, &mut cfg)?;

    let (session, mut rx) = PtySession::spawn(&cfg, host.bus.clone()).map_err(|e| e.to_string())?;
    let scrollback = Arc::new(StdMutex::new(Vec::<u8>::new()));
    let entry = PtyEntry {
        session,
        scrollback: Arc::clone(&scrollback),
    };

    {
        let mut sessions = host.pty_sessions.lock().await;
        validate_session_capacity(sessions.len())?;
        sessions.insert(sid.clone(), entry);
    }

    // Spawn the streaming reader loop detached on the tokio runtime so it never blocks
    // inline/headless command completion.
    let sid_reader = sid.clone();
    let host_reader = Arc::clone(&host);
    host.runtime().spawn(async move {
        let mut decoder = Utf8Stream::default();
        while let Some(chunk) = rx.recv().await {
            {
                let mut buf = scrollback
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                append_bounded_scrollback(&mut buf, &chunk);
            }
            let decoded = decoder.decode(&chunk);
            let (fg_proc, shell_fg) = if let Ok(guard) = host_reader.pty_sessions.try_lock() {
                guard
                    .get(&sid_reader)
                    .map(|e| {
                        (
                            e.session.foreground_process(),
                            e.session.shell_in_foreground(),
                        )
                    })
                    .unwrap_or((None, None))
            } else {
                (None, None)
            };

            if let Some(ref ui_proxy) = ui {
                let sid_ui = sid_reader.clone();
                ui_proxy.send(move |app: &mut App, _act| {
                    if let Some(tab) = app.terminal.tab_by_id_mut(&sid_ui) {
                        tab.foreground_process = fg_proc;
                        if shell_fg.is_some() {
                            tab.shell_in_foreground = shell_fg;
                        }
                        if !decoded.is_empty() {
                            let clean = ui::text::sanitize_display(decoded);
                            let lines = tab.buffer.push_str(&clean);
                            for line in lines {
                                push_line_bounded(&mut tab.model, TerminalLine::output(line));
                            }
                        }
                    }
                });
            }
        }
        // Shell exited: flush any remaining partial line and update tab status.
        if let Some(ref ui_proxy) = ui {
            let sid_ui = sid_reader.clone();
            ui_proxy.send(move |app: &mut App, _act| {
                if let Some(tab) = app.terminal.tab_by_id_mut(&sid_ui) {
                    let tail = ui::text::sanitize_display(tab.buffer.current_line());
                    if !tail.is_empty() {
                        push_line_bounded(&mut tab.model, TerminalLine::output(tail));
                    }
                    tab.buffer.clear();
                    tab.running = false;
                    tab.exited = true;
                    tab.foreground_process = None;
                    tab.shell_in_foreground = Some(false);
                    push_line_bounded(
                        &mut tab.model,
                        TerminalLine::toned(Tone::Neutral, "[shell exited]"),
                    );
                }
            });
        }
    });

    Ok((sid, proxy_url))
}

fn paste_into_running_pty(app: &mut App, sid: &str, safe_cmd: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let sid_owned = sid.to_string();
    let cmd_for_pty = safe_cmd.clone();
    app.spawn(
        async move {
            validate_write_size(cmd_for_pty.len())?;
            let guard = host.pty_sessions.lock().await;
            let entry = guard
                .get(&sid_owned)
                .ok_or_else(|| format!("PTY session '{sid_owned}' is not running."))?;
            entry
                .session
                .paste_command_for_review(&cmd_for_pty)
                .map_err(|e| e.to_string())
        },
        move |app, _act, res| match res {
            Ok(()) => {
                app.toast(Tone::Neutral, "Pasted command into Terminal for review.");
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Paste failed: {err}"));
            }
        },
    );
}

fn submit_command(app: &mut App, cmd: String) {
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

    // Handle local clear shortcut cleanly while still letting `clear` work locally.
    if trimmed == "clear" {
        if let Some(tab) = app.terminal.tab_by_id_mut(&sid) {
            tab.model.clear();
            tab.buffer.clear();
        }
        write_bytes_to_pty(app, &sid, b"clear\n".to_vec());
        return;
    }

    let decision = approval_gate::gate_command(&host.store, &trimmed, "operator");
    match decision {
        PolicyDecision::Deny { reason } => {
            let msg = format!("Blocked by policy: {reason}");
            app.terminal.blocked_banner = Some(msg.clone());
            app.terminal.pending_approval = None;
            if let Some(tab) = app.terminal.tab_by_id_mut(&sid) {
                push_line_bounded(
                    &mut tab.model,
                    TerminalLine::toned(Tone::Danger, format!("[blocked] {reason}")),
                );
            }
            app.toast(Tone::Danger, msg);
        }
        PolicyDecision::RequireApproval { reason } => {
            app.terminal.blocked_banner = None;
            if let Some(tab) = app.terminal.tab_by_id_mut(&sid) {
                push_line_bounded(
                    &mut tab.model,
                    TerminalLine::toned(Tone::Warning, format!("[approval required] {reason}")),
                );
            }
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
            write_bytes_to_pty(app, &sid, payload);
        }
    }
}

fn approve_pending_command(app: &mut App) {
    let Some(pending) = app.terminal.pending_approval.take() else {
        return;
    };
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
        write_bytes_to_pty(app, &pending.session_id, payload);
    } else {
        if let Some(tab) = app.terminal.tab_by_id_mut(&pending.session_id) {
            tab.model.set_input(pending.command.clone());
        }
        paste_into_running_pty(app, &pending.session_id, pending.command);
    }
}

fn write_bytes_to_pty(app: &mut App, sid: &str, bytes: Vec<u8>) {
    if let Err(err) = validate_write_size(bytes.len()) {
        app.toast(Tone::Danger, err);
        return;
    }
    let Some(host) = app.host.clone() else {
        return;
    };
    let sid_owned = sid.to_string();
    let sid = sid_owned.clone();
    app.spawn(
        async move {
            let guard = host.pty_sessions.lock().await;
            let entry = guard
                .get(&sid_owned)
                .ok_or_else(|| format!("Shell '{sid_owned}' is not running."))?;
            entry
                .session
                .write_input(&bytes)
                .map_err(|e| e.to_string())?;
            Ok::<(Option<String>, Option<bool>), String>((
                entry.session.foreground_process(),
                entry.session.shell_in_foreground(),
            ))
        },
        move |app, _act, res| match res {
            Ok((fg, shell_fg)) => {
                if let Some(tab) = app.terminal.tab_by_id_mut(&sid) {
                    tab.foreground_process = fg;
                    if shell_fg.is_some() {
                        tab.shell_in_foreground = shell_fg;
                    }
                }
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Terminal write failed: {err}"));
            }
        },
    );
}

/// Tell the PTY behind `sid` the grid its transcript now shows, when it changed.
fn resize_pty(app: &mut App, sid: &str, grid: (u16, u16)) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(tab) = app.terminal.tab_by_id_mut(sid) else {
        return;
    };
    let Some((seq, prev)) = tab.request_resize(grid) else {
        return;
    };
    let latest = Arc::clone(&tab.resize_seq);
    let sid_owned = sid.to_string();
    let sid_ui = sid.to_string();
    app.spawn(
        async move {
            let guard = host.pty_sessions.lock().await;
            if latest.load(Ordering::SeqCst) != seq {
                // A newer request holds the size the view wants; it applies its own grid.
                return Ok(());
            }
            match guard.get(&sid_owned) {
                Some(entry) => entry
                    .session
                    .resize(grid.0, grid.1)
                    .map_err(|e| e.to_string()),
                None => Ok(()),
            }
        },
        move |app, _, res: Result<(), String>| {
            let Err(err) = res else { return };
            let Some(tab) = app.terminal.tab_by_id_mut(&sid_ui) else {
                return;
            };
            tab.resize_failed(seq, prev);
            let title = tab.title.clone();
            app.toast(
                Tone::Danger,
                format!("{title}: terminal resize failed: {err}"),
            );
        },
    );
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

fn clear_active_tab(app: &mut App) {
    if let Some(tab) = app.terminal.active_tab_mut() {
        tab.model.clear();
        tab.buffer.clear();
        let sid = tab.id.clone();
        if let Some(host) = app.host.clone() {
            app.spawn(
                async move {
                    let guard = host.pty_sessions.lock().await;
                    if let Some(entry) = guard.get(&sid) {
                        let mut buf = entry
                            .scrollback
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        buf.clear();
                    }
                },
                |_, _, ()| {},
            );
        }
    }
}

fn send_raw_stdin(app: &mut App) {
    let Some(tab) = app.terminal.active_tab_mut() else {
        return;
    };
    if tab.raw_input.is_empty() {
        return;
    }
    let raw = std::mem::take(&mut tab.raw_input);
    let sid = tab.id.clone();
    write_bytes_to_pty(app, &sid, raw.into_bytes());
}

// ---- View --------------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let body_w = crate::shell::pane_body_width(app, cx, Pane::Terminal).unwrap_or(900.0);
    let size = Size::of(body_w);

    // Top session toolbar
    let tb = build_toolbar(app, cx, body_w, size);

    let Some(tab) = app.terminal.active_tab() else {
        return col()
            .key("terminal-root")
            .w_full()
            .h_full()
            .child(tb)
            .child(ui::divider(t))
            .child(ui::empty_state(
                cx,
                "terminal-empty",
                "No active shell",
                Some("Start a workspace-scoped native PTY shell with proxy routing and command safety checks."),
                Some(
                    ui::button(cx, "terminal-empty-new", "New Shell", Kind::Primary)
                        .icon(Builtin::Plus)
                        .on_press(|app, _| {
                            spawn_new_shell(app, None);
                        })
                        .build(cx),
                ),
            ));
    };

    // Session status bar (foreground process, proxy env status, cwd)
    let fg_tag = if tab.exited {
        ui::tag(cx, "Exited", Tone::Danger)
    } else if let Some(ref proc_name) = tab.foreground_process {
        ui::tag(cx, format!("fg: {proc_name}"), Tone::Warning)
    } else if tab.running && tab.shell_in_foreground == Some(false) {
        ui::tag(cx, "Job running", Tone::Warning)
    } else if tab.running {
        ui::tag(cx, "Shell idle", Tone::Success)
    } else {
        ui::tag(cx, "Starting…", Tone::Accent)
    };

    let proxy_tag = match (&tab.proxy_url, &app.proxy_addr) {
        (Some(p), _) => ui::tag(cx, format!("Proxy {p}"), Tone::Success),
        (None, Some(addr)) => ui::tag(cx, format!("New shells route via {addr}"), Tone::Accent),
        (None, None) => ui::tag(cx, "Direct (proxy off)", Tone::Neutral),
    };

    let cwd_text = tab.working_dir.clone();
    let status_bar = row()
        .key("terminal-status-bar")
        .shrink(0.0)
        .w_full()
        .h(tk.control_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(fg_tag)
        .child(proxy_tag)
        .child(
            role::caption(t, cwd_text.clone())
                .tooltip(cwd_text)
                .min_w(0.0)
                .grow(1.0),
        )
        .children((!tab.buffer.current_line().is_empty()).then(|| {
            let prompt_preview = tab.buffer.current_line().to_string();
            role::data_muted(t, prompt_preview.clone())
                .tooltip(prompt_preview)
                .min_w(0.0)
        }));

    // Optional policy banners
    let mut banners = col()
        .key("terminal-banners")
        .shrink(0.0)
        .w_full()
        .gap(space::SM);

    if let Some(ref msg) = app.terminal.blocked_banner {
        banners = banners.child(
            row()
                .pad_xy(tk.inset, space::XS)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    Banner::callout("terminal-blocked-banner", Tone::Danger, msg.clone())
                        .title("Command blocked by policy")
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::button(cx, "terminal-blocked-dismiss", "Dismiss", Kind::Ghost)
                        .on_press(|app, _| app.terminal.blocked_banner = None)
                        .build(cx),
                ),
        );
    }

    if let Some(ref pending) = app.terminal.pending_approval {
        let desc = format!("{} — `{}`", pending.reason, pending.command);
        let approve_label = if pending.execute {
            "Approve & Run"
        } else {
            "Approve & Paste"
        };
        banners = banners.child(
            row()
                .pad_xy(tk.inset, space::XS)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    Banner::callout("terminal-approval-banner", Tone::Warning, desc)
                        .title("Approval required")
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::button(cx, "terminal-approval-cancel", "Cancel", Kind::Ghost)
                        .on_press(|app, _| app.terminal.pending_approval = None)
                        .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "terminal-approval-confirm",
                        approve_label,
                        Kind::Primary,
                    )
                    .on_press(|app, _| approve_pending_command(app))
                    .build(cx),
                ),
        );
    }

    let console = build_console(cx, tab);

    // Raw stdin bar for direct keystrokes / interactive prompts
    let active_sid_ctrlc = tab.id.clone();
    let active_sid_eof = tab.id.clone();
    let raw_disabled = !tab.running;
    let raw_bar = row()
        .key("terminal-raw-bar")
        .shrink(0.0)
        .w_full()
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "terminal-raw-input",
                "Raw stdin",
                tab.raw_input.as_str(),
            )
            .placeholder("Send raw stdin (e.g. y, password, or input without newline)…")
            .on_change(|app, _, val| {
                if let Some(tab) = app.terminal.active_tab_mut() {
                    tab.raw_input = val;
                }
            })
            .on_submit(|app, _| send_raw_stdin(app))
            .build(cx)
            .grow(1.0)
            .min_w(0.0),
        )
        .child(
            ui::button(cx, "terminal-raw-send", "Send Raw", Kind::Quiet)
                .disabled(raw_disabled || tab.raw_input.is_empty())
                .on_press(|app, _| send_raw_stdin(app))
                .build(cx),
        )
        .children((size != Size::Compact).then(|| {
            ui::button(cx, "terminal-raw-ctrlc", "Ctrl+C", Kind::Quiet)
                .disabled(raw_disabled)
                .on_press(move |app, _| write_bytes_to_pty(app, &active_sid_ctrlc, vec![0x03]))
                .build(cx)
        }))
        .children((size != Size::Compact).then(|| {
            ui::button(cx, "terminal-raw-eof", "EOF", Kind::Ghost)
                .disabled(raw_disabled)
                .on_press(move |app, _| write_bytes_to_pty(app, &active_sid_eof, vec![0x04]))
                .build(cx)
        }));

    col()
        .key("terminal-root")
        .w_full()
        .h_full()
        .child(tb)
        .child(ui::divider(t))
        .child(status_bar)
        .child(ui::divider(t))
        .child(banners)
        .child(console)
        .child(ui::divider(t))
        .child(raw_bar)
}

fn build_console(cx: &Cx, tab: &TerminalTab) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let prompt_label = format!("{} $", tab.title);
    let cell_w = ui::data_w(tk.text.label.size, "0000000000") / 10.0;
    let line_h = tk.text.label.line + space::XS;
    let (pad_x, pad_y) = (tk.inset, tk.block);
    let grid_sid = tab.id.clone();

    let mut transcript = col()
        .key("terminal-transcript")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .stick_to_end()
        .on_scroll(move |app: &mut App, s: ScrollState| {
            let grid = pty_grid(s.viewport.w, s.viewport.h, cell_w, line_h, pad_x, pad_y);
            resize_pty(app, &grid_sid, grid);
        })
        .fill(ui::color::well(t))
        .pad_xy(pad_x, pad_y)
        .gap(space::XS);

    for line in tab.model.lines() {
        let clean = ui::text::sanitize_display(line.text.as_str());
        if line.is_command {
            transcript = transcript.child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Start)
                    .child(
                        role::data(t, prompt_label.as_str())
                            .weight(ui::tokens::SEMIBOLD)
                            .color(t.colors.accent)
                            .shrink(0.0),
                    )
                    .child(
                        text(clean)
                            .family(Family::Mono)
                            .font_size(tk.text.label.size)
                            .line_height(tk.text.label.line)
                            .color(t.colors.text_strong)
                            .min_w(0.0)
                            .grow(1.0),
                    ),
            );
        } else {
            let ink = match line.tone {
                Tone::Neutral => t.colors.text_body,
                Tone::Accent => t.colors.accent,
                Tone::Success => t.colors.success,
                Tone::Warning => t.colors.warning,
                Tone::Danger => t.colors.danger,
            };
            transcript = transcript.child(
                text(clean)
                    .family(Family::Mono)
                    .font_size(tk.text.label.size)
                    .line_height(tk.text.label.line)
                    .color(ink),
            );
        }
    }

    let cmd_input = ui::field(
        cx,
        "terminal-console:input",
        "Terminal command",
        tab.model.input(),
    )
    .placeholder("Type command and press Enter (policy-checked)…")
    .on_change(|app: &mut App, _, v| {
        active_model_mut(app).set_input(ui::text::sanitize_display(v));
    })
    .on_submit(|app: &mut App, _| {
        if let Some(cmd) = active_model_mut(app).submit() {
            submit_command(app, cmd);
        }
    })
    .build(cx)
    .on_key_with(|app: &mut App, _, ev: &KeyEvent| match ev.key.as_str() {
        "ArrowUp" => {
            active_model_mut(app).history_prev();
            true
        }
        "ArrowDown" => {
            active_model_mut(app).history_next();
            true
        }
        _ => false,
    })
    .grow(1.0)
    .min_w(0.0);

    let prompt_row = row()
        .key("terminal-prompt-bar")
        .shrink(0.0)
        .w_full()
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::data(t, prompt_label)
                .weight(ui::tokens::SEMIBOLD)
                .color(t.colors.accent)
                .shrink(0.0),
        )
        .child(cmd_input);

    col()
        .key("terminal-console")
        .role(Role::Region)
        .label(tab.title.clone())
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(transcript)
        .child(ui::divider(t))
        .child(prompt_row)
}

fn build_toolbar(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut tb = ui::toolbar("terminal-toolbar", width);

    // Session tabs
    let tab_count = app.terminal.tabs.len();
    for (idx, tab) in app.terminal.tabs.iter().enumerate() {
        let active = idx == app.terminal.active_idx;
        let label = tab.title.clone();
        let w = ui::text_w(tk.text.label.size, &label) + 24.0;
        let tab_btn = ui::button(
            cx,
            &format!("terminal-tab-{}", tab.id),
            &label,
            if active { Kind::Primary } else { Kind::Ghost },
        )
        .on_press(move |app, _| {
            app.terminal.active_idx = idx;
        })
        .build(cx);

        let mut item = Item::new(tab_btn, w.max(68.0));
        if !active {
            item = item.fold(
                1,
                MenuOption::new(label)
                    .checked(active)
                    .on_press(move |app: &mut App, _| {
                        app.terminal.active_idx = idx;
                    }),
            );
        }
        tb = tb.start(item);
    }

    // + New Shell
    let can_add = tab_count < MAX_PTY_SESSIONS && app.host.is_some();
    let new_label = if size == Size::Compact {
        "New"
    } else {
        "New Shell"
    };
    let new_btn = ui::button(cx, "terminal-new-shell", new_label, Kind::Quiet)
        .icon(Builtin::Plus)
        .disabled(!can_add)
        .on_press(|app, _| {
            spawn_new_shell(app, None);
        })
        .build(cx);
    let new_w = ui::text_w(tk.text.label.size, new_label) + 44.0;
    tb = tb.start(Item::new(new_btn, new_w));

    // Active tab controls on the right
    if let Some(tab) = app.terminal.active_tab() {
        let active_idx = app.terminal.active_idx;
        let sid_ctrlc = tab.id.clone();
        let running = tab.running;
        let has_output = !tab.model.lines().is_empty() || !tab.buffer.current_line().is_empty();

        let ctrlc_btn = ui::button(cx, "terminal-ctrlc", "Ctrl+C", Kind::Quiet)
            .disabled(!running)
            .on_press({
                let sid = sid_ctrlc.clone();
                move |app, _| write_bytes_to_pty(app, &sid, vec![0x03])
            })
            .build(cx);
        tb = tb.end(
            Item::new(ctrlc_btn, ui::text_w(tk.text.label.size, "Ctrl+C") + 28.0).fold(
                3,
                MenuOption::new("Send Ctrl+C (SIGINT)").on_press(move |app: &mut App, _| {
                    write_bytes_to_pty(app, &sid_ctrlc, vec![0x03]);
                }),
            ),
        );

        let clear_btn = ui::button(cx, "terminal-clear", "Clear", Kind::Ghost)
            .on_press(|app, _| clear_active_tab(app))
            .build(cx);
        tb = tb.end(
            Item::new(clear_btn, ui::text_w(tk.text.label.size, "Clear") + 24.0).fold(
                2,
                MenuOption::new("Clear transcript")
                    .on_press(|app: &mut App, _| clear_active_tab(app)),
            ),
        );

        let copy_btn = ui::button(cx, "terminal-copy", "Copy Output", Kind::Ghost)
            .disabled(!has_output)
            .on_press(copy_active_output)
            .build(cx);
        tb = tb.end(
            Item::new(
                copy_btn,
                ui::text_w(tk.text.label.size, "Copy Output") + 24.0,
            )
            .fold(
                1,
                MenuOption::new("Copy output").on_press(copy_active_output),
            ),
        );

        let close_btn = ui::icon_button(cx, "terminal-close-tab", "Close Shell", Builtin::Close)
            .on_press(move |app, _| close_tab(app, active_idx))
            .build(cx);
        tb = tb.end(Item::new(close_btn, tk.control_h));
    }

    tb.build(app, cx)
}

/// Copy the active shell's transcript, built only when asked for.
fn copy_active_output(app: &mut App, act: &mut Act) {
    if let Some(text) = app.terminal.active_tab().map(TerminalTab::transcript_text) {
        act.copy(text);
        app.toast(Tone::Neutral, "Copied terminal output.");
    }
}

/// The active session's transcript, built when called, for find.
pub(crate) fn find_output(app: &App) -> Option<impl Fn() -> String + '_> {
    let tab = app.terminal.active_tab()?;
    Some(move || tab.transcript_text())
}

// ---- Unit tests --------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use penta_core::{ApprovalRuleRecord, EventBus, WorkspaceStore};

    #[test]
    fn ansi_line_buffer_strips_csi_osc_and_handles_chunk_boundaries() {
        let mut buf = AnsiLineBuffer::new();
        // Split a CSI color sequence and an OSC title across two chunks.
        let l1 = buf.push_str("\x1b[32mhello ");
        assert!(l1.is_empty());
        assert_eq!(buf.current_line(), "hello ");

        let l2 = buf.push_str("\x1b[1;34mworld\x1b[0m\r\n\x1b]0;Window");
        assert_eq!(l2, vec!["hello world"]);

        let l3 = buf.push_str(" Title\x07line two\n");
        assert_eq!(l3, vec!["line two"]);

        // Carriage return overwrites current line (progress bar behavior).
        let l4 = buf.push_str("10%\r50%\r100%\n");
        assert_eq!(l4, vec!["100%"]);

        // Backspace erases last char.
        let l5 = buf.push_str("abc\x08d\n");
        assert_eq!(l5, vec!["abd"]);
    }

    #[test]
    fn a_failed_resize_is_retried_and_only_the_newest_request_counts() {
        let mut tab = TerminalTab::new("s1".into(), "Shell 1".into(), "/tmp".into(), None);
        tab.running = true;
        let Some((first, _)) = tab.request_resize((100, 30)) else {
            panic!("a new grid is a resize request");
        };
        let Some((second, prev)) = tab.request_resize((80, 24)) else {
            panic!("a new grid is a resize request");
        };
        assert_eq!(prev, (100, 30));
        // Only the newest ticket is current; the older task must not apply its grid.
        assert_ne!(tab.resize_seq.load(Ordering::SeqCst), first);
        assert_eq!(tab.resize_seq.load(Ordering::SeqCst), second);
        // The older request failing does not touch the newer recorded grid.
        tab.resize_failed(first, INITIAL_PTY_GRID);
        assert_eq!(tab.pty_grid, (80, 24));
        // The newest failing un-records it, so the same view size asks again.
        tab.resize_failed(second, prev);
        assert!(tab.request_resize((80, 24)).is_some());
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
    fn bounded_scrollback_and_capacity_enforce_hard_caps() {
        let mut scroll = Vec::new();
        let big = vec![b'a'; MAX_PTY_SCROLLBACK_BYTES + 4096];
        append_bounded_scrollback(&mut scroll, &big);
        assert_eq!(scroll.len(), MAX_PTY_SCROLLBACK_BYTES);

        append_bounded_scrollback(&mut scroll, b"TAIL");
        assert_eq!(scroll.len(), MAX_PTY_SCROLLBACK_BYTES);
        assert!(scroll.ends_with(b"TAIL"));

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
    async fn real_pty_spawns_echoes_clean_output_and_drops_cleanly() {
        let bus = EventBus::new();
        let cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        let (session, mut rx) = PtySession::spawn(&cfg, bus).expect("spawn pty");

        // Verify resize and paste_command_for_review work, then send newline + exit.
        session.resize(100, 30).expect("resize");
        assert!(session.resize(0, 30).is_err());
        session
            .paste_command_for_review("echo PENTA_WEFT_PTY_OK")
            .expect("paste");
        session.write_input(b"\nexit\n").expect("write");

        let mut utf8 = Utf8Stream::default();
        let mut line_buf = AnsiLineBuffer::new();
        let mut lines = Vec::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(12);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(400), rx.recv()).await {
                Ok(Some(chunk)) => {
                    let text = utf8.decode(&chunk);
                    let emitted = line_buf.push_str(&text);
                    lines.extend(emitted);
                    if lines.iter().any(|l| l.contains("PENTA_WEFT_PTY_OK"))
                        || line_buf.current_line().contains("PENTA_WEFT_PTY_OK")
                    {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {}
            }
        }
        let combined = format!("{}\n{}", lines.join("\n"), line_buf.current_line());
        assert!(
            combined.contains("PENTA_WEFT_PTY_OK"),
            "expected PENTA_WEFT_PTY_OK in cleaned PTY output, got: {combined:?}"
        );
        // Dropping `session` terminates child cleanly without hanging.
        drop(session);
    }
}

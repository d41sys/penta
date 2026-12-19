//! What the operator does with the screen rather than with the shell: jumping between
//! prompts, folding output, copying a command or its output, running one again, opening links,
//! copying a selection, and what find and the footer ask of the terminal.

use std::path::PathBuf;

use weft::kit::Tone;
use weft::{Act, Point};

use super::links::Target;
use super::session::rerun_in_pty;
use super::view::{self, item_at};
use crate::App;

/// The id of the current pane's console list, for scrolling it.
fn lines(app: &App) -> String {
    super::Of(app.terminal.current).key("terminal-lines")
}

/// The operator typed: the next jump starts from the end again.
pub(super) fn typed(app: &mut App, sid: &str) {
    if let Some(tab) = app.terminal.tab_by_id_mut(sid) {
        tab.jump_from = None;
    }
}

/// Copy what the active session shows (scrollback and screen), built only when asked for.
pub(super) fn copy_active_output(app: &mut App, act: &mut Act) {
    if let Some(text) = app.terminal.active_tab().map(|t| t.screen.text()) {
        act.copy(text);
        app.toast(Tone::Neutral, "Copied terminal output.");
    }
}

/// Scrolls the active console to the prompt before (`forward` false) or after the one last
/// jumped to, from the end the first time.
pub(super) fn jump_prompt(app: &mut App, act: &mut Act, forward: bool) {
    let Some(tab) = app.terminal.active_tab_mut() else {
        return;
    };
    let blocks = tab.screen.blocks();
    let target = if forward {
        tab.jump_from
            .and_then(|from| blocks.prompt_after(from))
            .map(|b| b.start)
    } else {
        let from = tab
            .jump_from
            .or_else(|| blocks.list().last().map(|b| b.start));
        from.and_then(|from| blocks.prompt_before(from))
            .map(|b| b.start)
    };
    let shown = tab.shown_rows();
    let items = view::items(tab, shown, None);
    match target {
        Some(start) => {
            tab.jump_from = Some(start);
            act.scroll_center_row(lines(app), item_at(&items, start));
        }
        None if forward => {
            // Past the last prompt: the end.
            tab.jump_from = None;
            act.scroll_center_row(lines(app), items.len().saturating_sub(1));
        }
        None => {}
    }
}

/// Shows row `line` of the text of the terminal find is open in (the row find counted): the view leaves the
/// block that hides it unfolded while it is the current match.
pub(crate) fn reveal_row(app: &App, act: &mut Act, line: usize) {
    let of = super::Of(crate::shell::find::instance(app));
    let Some(tab) = app.terminal.tab_of(of.0) else {
        return;
    };
    let abs = tab.screen.first_row() + line as u64;
    let items = view::items(tab, tab.shown_rows(), Some(abs));
    act.scroll_center_row(of.key("terminal-lines"), item_at(&items, abs));
}

pub(super) fn toggle_fold(app: &mut App, _: &mut Act, sid: &str, id: u64) {
    let threshold = app.shell.terminal_security_prefs.fold_output_lines;
    if let Some(tab) = app.terminal.tab_by_id_mut(sid)
        && let Some(b) = tab.screen.blocks_mut().get_mut(id)
        && (b.can_fold_at(threshold) || b.folded)
    {
        b.folded = !b.folded;
    }
}

pub(super) fn copy_command(app: &mut App, act: &mut Act, sid: &str, id: u64) {
    let command = app
        .terminal
        .tab_by_id(sid)
        .and_then(|t| t.screen.blocks().get(id))
        .and_then(|b| b.command.clone());
    if let Some(command) = command {
        act.copy(command);
        app.toast(Tone::Neutral, "Copied the command.");
    }
}

/// The text of a finished block's output rows, as the screen holds them now.
pub(super) fn output_text(tab: &super::TerminalTab, id: u64) -> Option<String> {
    let b = tab.screen.blocks().get(id)?;
    let (from, to) = (b.out_start?, b.end?);
    let mut lines: Vec<String> = Vec::new();
    for abs in from..to {
        lines.push(tab.screen.row_text(abs)?);
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Some(out)
}

pub(super) fn copy_output(app: &mut App, act: &mut Act, sid: &str, id: u64) {
    let text = app.terminal.tab_by_id(sid).and_then(|t| output_text(t, id));
    match text {
        Some(text) => {
            act.copy(text);
            app.toast(Tone::Neutral, "Copied the output.");
        }
        None => app.toast(
            Tone::Warning,
            "That output has scrolled out of the terminal.",
        ),
    }
}

/// Types the block's command again and presses Enter: the shell's hook checks it as any line.
pub(super) fn rerun(app: &mut App, _: &mut Act, sid: &str, id: u64) {
    let command = app
        .terminal
        .tab_by_id(sid)
        .and_then(|t| t.screen.blocks().get(id))
        .and_then(|b| b.command.clone());
    if let Some(command) = command {
        rerun_in_pty(app, sid, command);
    }
}

/// A drag that selected text ended: copy it when Settings › Terminal › Copy on select is on.
pub(super) fn selection_finished(app: &mut App, act: &mut Act) {
    if app.shell.terminal_prefs.copy_on_select {
        act.copy_selection();
    }
}

/// A click without a drag at `at` (a point of the rows' box): opens the link under it.
pub(super) fn click_at(
    app: &mut App,
    act: &mut Act,
    sid: &str,
    at: Point,
    cell_w: f32,
    line_h: f32,
) {
    let Some(tab) = app.terminal.tab_by_id(sid) else {
        return;
    };
    let target = view::link_under(tab, at, cell_w, line_h);
    let cwd = tab
        .screen
        .blocks()
        .shell
        .cwd
        .clone()
        .unwrap_or_else(|| tab.working_dir.clone());
    if let Some(target) = target {
        open_link(app, act, &cwd, target);
    }
}

/// Opens a link: a web address through the system's opener, a file in the Files tab.
pub(super) fn open_link(app: &mut App, act: &mut Act, cwd: &str, target: Target) {
    match target {
        Target::Url(url) => act.open_url(url),
        Target::Path { path, line } => {
            let full = resolve(&path, cwd);
            if let Err(why) = crate::panes::files::open_path(app, act, &full, line) {
                app.toast(Tone::Warning, why);
            }
        }
    }
}

/// `path` as written in the shell's folder `cwd`: `~/` is the home folder, a relative path is
/// under `cwd`.
pub(super) fn resolve(path: &str, cwd: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    let p = PathBuf::from(path);
    if p.is_absolute() {
        p
    } else {
        PathBuf::from(cwd).join(p)
    }
}

/// What the footer shows of the focused terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FooterInfo {
    /// The shell's folder.
    pub directory: Option<String>,
    pub branch: Option<String>,
    /// The branch has uncommitted changes.
    pub dirty: bool,
    pub last_command: Option<String>,
    /// How the last command ended; `None` while it runs.
    pub last_status: Option<i32>,
    pub running: bool,
}

/// The active terminal's folder, branch and last command, for the footer; `None` when no
/// terminal is open or its shell has said nothing yet.
pub fn footer_info(app: &App) -> Option<FooterInfo> {
    let tab = app.terminal.active_tab()?;
    let shell = &tab.screen.blocks().shell;
    let directory = shell.cwd.clone();
    if directory.is_none() && shell.last_command.is_none() {
        return None;
    }
    Some(FooterInfo {
        directory,
        branch: shell.branch.clone(),
        dirty: shell.dirty == Some(true),
        last_command: shell.last_command.clone(),
        last_status: shell.last_status,
        running: tab.life == super::Life::Running && tab.screen.blocks().running().is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_read_in_the_shells_folder() {
        assert_eq!(resolve("/etc/hosts", "/lab"), PathBuf::from("/etc/hosts"));
        assert_eq!(resolve("src/a.rs", "/lab"), PathBuf::from("/lab/src/a.rs"));
        assert_eq!(resolve("./a.rs", "/lab"), PathBuf::from("/lab/./a.rs"));
    }
}

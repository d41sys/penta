//! The Terminal section: the shell a new terminal runs, its scrollback and text size.

use weft::kit::Tone;
use weft::{Align, Cx, El, col, row};

use crate::App;
use crate::shell::appearance::TERMINAL_TEXT_RANGE;
use ui::{self, Kind, Size, Tokens, space, text};

use super::change;
use super::prefs::validate_shell_setting;
use settings::terminal::{
    ClipboardWritePolicy, FOLD_OUTPUT_LINES_RANGE, GROUP, SCROLLBACK_RANGE, SCROLLBACK_ROWS,
    SECURITY_GROUP, TerminalPrefs, TerminalSecurityPrefs,
};
use settings_ui::page::{self, Group, Named, Row, Stepper, footer, status_text};

#[derive(Debug, Default)]
pub(super) struct WorkbenchState {
    pub terminal: TerminalPrefs,
    pub terminal_saved: Option<TerminalPrefs>,
    pub security: TerminalSecurityPrefs,
    pub security_saved: Option<TerminalSecurityPrefs>,
    pub shell_status: Option<Result<Option<String>, String>>,
}

impl WorkbenchState {
    fn terminal_dirty(&self) -> bool {
        self.terminal_saved
            .as_ref()
            .is_some_and(|saved| *saved != self.terminal)
            || self
                .security_saved
                .as_ref()
                .is_some_and(|saved| *saved != self.security)
    }
}

/// Start the drafts from what the settings file says, once.
pub(super) fn load_terminal(app: &mut App) {
    if app.scope.workbench.terminal_saved.is_some() {
        return;
    }
    let prefs = app.shell.terminal_prefs.clone();
    let sec = app.shell.terminal_security_prefs.clone();
    let wb = &mut app.scope.workbench;
    wb.shell_status = Some(validate_shell_setting(&prefs.shell));
    wb.terminal = prefs.clone();
    wb.terminal_saved = Some(prefs);
    wb.security = sec.clone();
    wb.security_saved = Some(sec);
}

fn save_terminal(app: &mut App) {
    let prefs = app.scope.workbench.terminal.clone().normalized();
    let sec = app.scope.workbench.security.clone().normalized();
    let check = validate_shell_setting(&prefs.shell);
    app.scope.workbench.shell_status = Some(check.clone());
    if let Err(err) = check {
        app.toast(Tone::Danger, format!("Shell not saved: {err}"));
        return;
    }
    if !app.save_setting(GROUP, &prefs) || !app.save_setting(SECURITY_GROUP, &sec) {
        return;
    }
    app.shell.terminal_prefs = prefs.clone();
    app.shell.terminal_security_prefs = sec.clone();
    let wb = &mut app.scope.workbench;
    wb.terminal = prefs.clone();
    wb.terminal_saved = Some(prefs);
    wb.security = sec.clone();
    wb.security_saved = Some(sec);
    app.toast(Tone::Success, "Terminal settings saved.");
}

/// The shell row's control: the command, and what it resolves to.
fn shell_control(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let wb = &app.scope.workbench;
    let note = |tone: Tone, tag: &str, words: String| {
        let mut words = text::label(t, words.clone())
            .key("settings-terminal-shell-resolved")
            .tooltip(words)
            .grow(1.0)
            .min_w(0.0);
        if tone == Tone::Danger {
            words = words.color(t.colors.danger);
        }
        row()
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(ui::tag(cx, tag, tone))
            .child(words)
    };
    let mut shell = col().w_full().gap(tk.gap).child(
        ui::field(
            cx,
            "settings-terminal-shell",
            "Shell command",
            wb.terminal.shell.clone(),
        )
        .placeholder("/bin/zsh -l")
        .on_change(|s: &mut App, _, v| {
            s.scope.workbench.shell_status = Some(validate_shell_setting(&v));
            s.scope.workbench.terminal.shell = v;
        })
        .on_submit(|s: &mut App, _| save_terminal(s))
        .build(cx)
        .w_full(),
    );
    match &wb.shell_status {
        Some(Ok(Some(resolved))) => {
            shell = shell.child(note(Tone::Success, "Found", resolved.clone()))
        }
        Some(Ok(None)) => {
            shell = shell.child(note(
                Tone::Neutral,
                "Default",
                "Your login shell.".to_string(),
            ));
        }
        Some(Err(err)) => shell = shell.child(note(Tone::Danger, "Not found", err.clone())),
        None => {}
    }
    shell
}

pub(super) fn load_terminal_section(app: &mut App) {
    load_terminal(app);
}

pub(super) fn terminal_groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let wb = &app.scope.workbench;
    let rows = wb.terminal.clone().normalized().scrollback;
    let default_rows = SCROLLBACK_ROWS;
    let scrollback = Stepper {
        base: "scrollback",
        shown: format!("{rows} lines"),
        can_down: rows > SCROLLBACK_RANGE.0,
        can_up: rows < SCROLLBACK_RANGE.1,
        is_default: rows == default_rows,
    }
    .build(
        cx,
        |s: &mut App, _| nudge_scrollback(s, false),
        |s: &mut App, _| nudge_scrollback(s, true),
        move |s: &mut App, _| s.scope.workbench.terminal.scrollback = default_rows,
    );
    let delta = app.shell.appearance.terminal_text;
    let tk = Tokens::of(cx.theme());
    let text_size = Stepper {
        base: "terminal-text",
        shown: format!("{} px", crate::panes::terminal::text_metrics(&tk, delta).0),
        can_down: delta > TERMINAL_TEXT_RANGE.0,
        can_up: delta < TERMINAL_TEXT_RANGE.1,
        is_default: delta == 0,
    }
    .build(
        cx,
        |s: &mut App, a| {
            change(s, a, |ap| {
                page::nudge(&mut ap.terminal_text, false, 1, TERMINAL_TEXT_RANGE)
            })
        },
        |s: &mut App, a| {
            change(s, a, |ap| {
                page::nudge(&mut ap.terminal_text, true, 1, TERMINAL_TEXT_RANGE)
            })
        },
        |s: &mut App, a| change(s, a, |ap| ap.terminal_text = 0),
    );
    vec![
        Group::new(
            "Shell",
            vec![
                Row::stacked(
                    cx,
                    "settings-row-terminal-shell",
                    "Shell",
                    "The command a new terminal runs. Leave it empty for your login shell.",
                    shell_control(app, cx),
                ),
                Row::auto(
                    cx,
                    size,
                    "settings-row-scrollback",
                    "Scrollback",
                    "How many lines of output a terminal keeps above the screen.",
                    scrollback,
                ),
                page::switch(
                    cx,
                    "terminal-native-prompt",
                    "Draw the prompt in Penta",
                    "Penta draws the directory, branch and last status above the prompt when the shell has Penta's hooks (zsh, bash). Applies to terminals you open after saving.",
                    wb.terminal.native_prompt,
                    |s: &mut App, _, on| s.scope.workbench.terminal.native_prompt = on,
                ),
            ],
        )
        .notes(["The shell and the scrollback apply to terminals you open after saving."]),
        Group::new(
            "Display",
            vec![
                page::switch(
                    cx,
                    "terminal-copy-on-select",
                    "Copy on select",
                    "Selecting text in a terminal copies it to the clipboard.",
                    wb.terminal.copy_on_select,
                    |s: &mut App, _, on| s.scope.workbench.terminal.copy_on_select = on,
                ),
                Row::auto(
                    cx,
                    size,
                    "settings-row-terminal-text",
                    "Text size",
                    "The size of the terminal's text. The interface's own size is under Appearance.",
                    text_size,
                ),
                Row::auto(
                    cx,
                    size,
                    "settings-row-terminal-fold",
                    "Fold output lines",
                    "Auto-collapse command blocks longer than this many rows (0 disables folding).",
                    Stepper {
                        base: "terminal-fold",
                        shown: if wb.security.fold_output_lines == 0 {
                            "Off".to_string()
                        } else {
                            format!("{} lines", wb.security.fold_output_lines)
                        },
                        can_down: wb.security.fold_output_lines > FOLD_OUTPUT_LINES_RANGE.0,
                        can_up: wb.security.fold_output_lines < FOLD_OUTPUT_LINES_RANGE.1,
                        is_default: wb.security.fold_output_lines
                            == TerminalSecurityPrefs::default().fold_output_lines,
                    }
                    .build(
                        cx,
                        |s: &mut App, _| {
                            page::nudge(
                                &mut s.scope.workbench.security.fold_output_lines,
                                false,
                                2,
                                FOLD_OUTPUT_LINES_RANGE,
                            )
                        },
                        |s: &mut App, _| {
                            page::nudge(
                                &mut s.scope.workbench.security.fold_output_lines,
                                true,
                                2,
                                FOLD_OUTPUT_LINES_RANGE,
                            )
                        },
                        |s: &mut App, _| {
                            s.scope.workbench.security.fold_output_lines =
                                TerminalSecurityPrefs::default().fold_output_lines
                        },
                    ),
                ),
                page::switch(
                    cx,
                    "terminal-lenses",
                    "Security command lenses",
                    "Render structured native tables for nmap, httpx, nuclei, ffuf, dig, curl, openssl, and git output.",
                    wb.security.command_lenses_enabled,
                    |s: &mut App, _, on| s.scope.workbench.security.command_lenses_enabled = on,
                ),
            ],
        ),
        Group::new(
            "Security and paste guards",
            vec![
                page::choice(
                    app,
                    cx,
                    size,
                    Named {
                        base: "terminal-osc52",
                        label: "Clipboard write (OSC 52)",
                        help: "Allow writes the text a program sends. Ask and Deny write nothing; Ask tells you when a program tried.",
                    },
                    &ClipboardWritePolicy::ALL.map(|p| (p, p.label())),
                    wb.security.clipboard_write,
                    |s: &mut App, _, v| s.scope.workbench.security.clipboard_write = v,
                ),
                page::switch(
                    cx,
                    "terminal-risky-paste",
                    "Confirm risky or multi-line pastes",
                    "Hold pastes containing shell pipes, destructive commands, or 4+ lines.",
                    wb.security.paste.confirm_risky_paste,
                    |s: &mut App, _, on| s.scope.workbench.security.paste.confirm_risky_paste = on,
                ),
                page::switch(
                    cx,
                    "terminal-quote-urls",
                    "Quote URLs at prompt",
                    "Automatically single-quote pasted http(s) URLs containing shell metacharacters.",
                    wb.security.paste.quote_urls_at_prompt,
                    |s: &mut App, _, on| s.scope.workbench.security.paste.quote_urls_at_prompt = on,
                ),
            ],
        ),
    ]
}

fn nudge_scrollback(app: &mut App, up: bool) {
    page::nudge(
        &mut app.scope.workbench.terminal.scrollback,
        up,
        1_000,
        SCROLLBACK_RANGE,
    );
}

pub(super) fn terminal_actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let wb = &app.scope.workbench;
    let dirty = wb.terminal_dirty();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-terminal-status",
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-terminal-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .on_press(|s: &mut App, _| save_terminal(s))
                .build(cx),
        ],
    ))
}

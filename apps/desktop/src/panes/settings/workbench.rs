//! The Terminal section (the shell a new terminal runs, its scrollback and text size) and the
//! Keyboard section (every shortcut, found by the Settings search).

use weft::kit::Tone;
use weft::{Align, Cx, El, col, row};

use crate::App;
use crate::shell::appearance::TERMINAL_TEXT_RANGE;
use crate::ui::{self, Kind, Size, Tokens, space, text};

use super::change;
use super::page::{self, Group, Row, Stepper, footer, status_text};
use super::prefs::{
    SCROLLBACK_RANGE, TERMINAL_PREFS_KV, TerminalPrefs, load_terminal_prefs, save_kv_json,
    validate_shell_setting,
};

#[derive(Debug, Default)]
pub(super) struct WorkbenchState {
    pub terminal_loaded: bool,
    pub terminal: TerminalPrefs,
    pub terminal_saved: Option<TerminalPrefs>,
    pub terminal_saving: bool,
    pub shell_status: Option<Result<Option<String>, String>>,
}

impl WorkbenchState {
    fn terminal_dirty(&self) -> bool {
        self.terminal_saved
            .as_ref()
            .is_some_and(|saved| *saved != self.terminal)
    }
}

pub(super) fn load_terminal(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.workbench.terminal_loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let prefs = load_terminal_prefs(&host.store)?;
                let check = validate_shell_setting(&prefs.shell);
                Ok::<_, String>((prefs, check))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((prefs, check)) => {
                let wb = &mut app.scope.workbench;
                wb.terminal = prefs.clone();
                wb.terminal_saved = Some(prefs);
                wb.shell_status = Some(check);
            }
            Err(e) => app.toast(Tone::Danger, format!("Terminal settings: {e}")),
        },
    );
}

fn save_terminal(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workbench.terminal_saving {
        return;
    }
    let prefs = app.scope.workbench.terminal.clone();
    let check = validate_shell_setting(&prefs.shell);
    app.scope.workbench.shell_status = Some(check.clone());
    if let Err(err) = check {
        app.toast(Tone::Danger, format!("Shell not saved: {err}"));
        return;
    }
    app.scope.workbench.terminal_saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_kv_json(&host.store, TERMINAL_PREFS_KV, &prefs)?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workbench.terminal_saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.workbench.terminal_saved = Some(prefs);
                    app.toast(Tone::Success, "Shell saved. New terminals start with it.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Shell not saved: {e}")),
            }
        },
    );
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
    if !app.scope.workbench.terminal_loaded {
        load_terminal(app);
    }
}

pub(super) fn terminal_groups(app: &App, cx: &Cx, size: Size) -> Vec<Group> {
    let wb = &app.scope.workbench;
    let rows = wb.terminal.scrollback_rows();
    let default_rows = crate::panes::terminal::SCROLLBACK_ROWS;
    let scrollback = Stepper {
        base: "scrollback",
        shown: format!("{rows} lines"),
        can_down: rows > SCROLLBACK_RANGE.0,
        can_up: rows < SCROLLBACK_RANGE.1,
        is_default: rows == default_rows,
    }
    .build(
        cx,
        |s, _| nudge_scrollback(s, false),
        |s, _| nudge_scrollback(s, true),
        move |s, _| s.scope.workbench.terminal.scrollback = default_rows,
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
        |s, a| {
            change(s, a, |ap| {
                page::nudge(&mut ap.terminal_text, false, 1, TERMINAL_TEXT_RANGE)
            })
        },
        |s, a| {
            change(s, a, |ap| {
                page::nudge(&mut ap.terminal_text, true, 1, TERMINAL_TEXT_RANGE)
            })
        },
        |s, a| change(s, a, |ap| ap.terminal_text = 0),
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
                    |s, _, on| s.scope.workbench.terminal.native_prompt = on,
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
                    |s, _, on| s.scope.workbench.terminal.copy_on_select = on,
                ),
                Row::auto(
                cx,
                size,
                "settings-row-terminal-text",
                "Text size",
                "The size of the terminal's text. The interface's own size is under Appearance.",
                text_size,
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
                .loading(wb.terminal_saving)
                .on_press(|s: &mut App, _| save_terminal(s))
                .build(cx),
        ],
    ))
}

/// Every shortcut, found by its name or its keys. They are fixed: the table that registers them
/// holds one chord each, so there is nothing here to rebind.
pub(super) fn keyboard_groups(_app: &App, cx: &Cx, _size: Size) -> Vec<Group> {
    let rows = crate::shell::shortcut_table()
        .into_iter()
        .enumerate()
        .map(|(i, (label, keys))| {
            Row::inline(
                cx,
                &format!("settings-shortcut-{i}"),
                label,
                "",
                ui::key_hint(cx, [keys.as_str()]),
            )
            .also(&keys)
        })
        .collect();
    vec![
        Group::new("Shortcuts", rows)
            .notes(["Shortcuts are fixed in this version. Search by name or by the keys."]),
    ]
}

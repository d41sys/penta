//! The Terminal section (the shell a new terminal runs) and the Keyboard section (every
//! shortcut, filtered by name or keys).

use weft::kit::Tone;
use weft::{Align, Cx, El, col, row};

use crate::App;
use crate::ui::{self, Kind, Tokens, form, space, text};

use super::prefs::{
    TERMINAL_PREFS_KV, TerminalPrefs, load_terminal_prefs, save_kv_json, validate_shell_setting,
};
use super::{footer, status_text};

#[derive(Debug, Default)]
pub(super) struct WorkbenchState {
    pub terminal_loaded: bool,
    pub terminal: TerminalPrefs,
    pub terminal_saved: Option<TerminalPrefs>,
    pub terminal_saving: bool,
    pub shell_status: Option<Result<Option<String>, String>>,
    /// The Keyboard section's filter.
    pub shortcut_filter: String,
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

pub(super) fn terminal_section(app: &App, cx: &Cx) -> El<App> {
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
    let rows = vec![form::stacked(
        cx,
        "settings-row-terminal-shell",
        "Shell",
        "The command a new terminal runs. Leave it empty for your login shell.",
        shell,
    )];
    form::rows(cx, "settings-terminal", rows)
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

/// The shortcuts whose name or keys hold `filter`, case aside.
fn shortcuts_matching(
    table: Vec<(&'static str, String)>,
    filter: &str,
) -> Vec<(&'static str, String)> {
    let q = filter.trim().to_lowercase();
    table
        .into_iter()
        .filter(|(label, keys)| {
            q.is_empty() || label.to_lowercase().contains(&q) || keys.to_lowercase().contains(&q)
        })
        .collect()
}

pub(super) fn keyboard_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let filter = &app.scope.workbench.shortcut_filter;
    let shown = shortcuts_matching(crate::shell::shortcut_table(), filter);
    let search = ui::field(
        cx,
        "settings-keyboard-filter",
        "Filter shortcuts",
        filter.clone(),
    )
    .placeholder("Filter by name or keys")
    .on_change(|s: &mut App, _, v| s.scope.workbench.shortcut_filter = v)
    .build(cx)
    .w_full();
    let mut rows = Vec::with_capacity(shown.len());
    for (i, (label, keys)) in shown.iter().enumerate() {
        rows.push(
            row()
                .key(format!("settings-shortcut-{i}"))
                .w_full()
                .h(tk.row_h)
                .gap(tk.gap)
                .align(Align::Center)
                .child(text::body(t, *label).tooltip(*label).grow(1.0).min_w(0.0))
                .child(ui::key_hint(cx, [keys.as_str()])),
        );
    }
    let mut body = col()
        .key("settings-keyboard")
        .w_full()
        .gap(tk.block)
        .child(search);
    body = if rows.is_empty() {
        body.child(
            text::label(
                t,
                format!("No shortcut matches \u{201c}{}\u{201d}.", filter.trim()),
            )
            .key("settings-keyboard-none"),
        )
    } else {
        body.child(form::rows(cx, "settings-keyboard-table", rows))
    };
    body
}

#[cfg(test)]
mod tests {
    use super::shortcuts_matching;

    #[test]
    fn the_shortcut_filter_matches_names_and_keys_case_aside() {
        let table = vec![
            ("Open command palette", "⌘K".to_string()),
            ("Settings", "⌘,".to_string()),
        ];
        assert_eq!(shortcuts_matching(table.clone(), "").len(), 2);
        assert_eq!(
            shortcuts_matching(table.clone(), "PALETTE"),
            vec![("Open command palette", "⌘K".to_string())]
        );
        assert_eq!(
            shortcuts_matching(table.clone(), "⌘,"),
            vec![("Settings", "⌘,".to_string())]
        );
        assert!(shortcuts_matching(table, "zzz").is_empty());
    }
}

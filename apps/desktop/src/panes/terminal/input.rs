//! What the operator does to a shell: keys, text, an input method's composition and pastes go
//! straight to its terminal, as they do in any terminal. There is no separate command line: the
//! shell's own line editor draws on the screen, and its hook checks the line when Enter is
//! pressed (see `session`).
//!
//! The one element that takes the focus is a field with no value, hung at the cursor: it is how
//! the window offers text and an input method's composition. Whatever it catches goes to the
//! terminal and the field is empty again.

use weft::{Act, Align, Cx, El, Family, KeyEvent, text_field};

use super::actions;
use super::keys::{paste_bytes, raw_key_bytes};
use super::session::{Input, paste_to_pty, write_bytes_to_pty};
use super::{Of, TerminalTab, raw_mode};
use crate::App;

/// The key of the field that takes the keys.
pub(super) const INPUT_KEY: &str = "terminal-console:input:input";
/// The key of the exited strip's Restart button.
pub(super) const RESTART_KEY: &str = "terminal-restart";

/// Who the operator's input is for: a program that holds the terminal, or the shell.
pub(super) fn kind_for(tab: &TerminalTab) -> Input {
    if raw_mode(tab) {
        Input::Raw
    } else {
        Input::Keys
    }
}

/// The field at the cursor.
pub(super) fn input_field(cx: &Cx, of: Of, tab: &TerminalTab, size: f32) -> El<App> {
    let t = cx.theme();
    let sid_keys = tab.id.clone();
    let sid_change = tab.id.clone();
    let sid_paste = tab.id.clone();
    text_field(of.key(INPUT_KEY))
        .plain()
        .label(cx.text("terminal.input"))
        .value("")
        .family(Family::Mono)
        .font_size(size)
        .color(t.colors.text_strong)
        // The screen draws the cursor.
        .caret_color(weft::Color::rgba8(0, 0, 0, 0))
        .on_change(move |app: &mut App, _, v: &str| {
            if v.is_empty() {
                return;
            }
            let Some(tab) = app.terminal.tab_by_id(&sid_change) else {
                return;
            };
            let kind = kind_for(tab);
            actions::typed(app, &sid_change);
            write_bytes_to_pty(app, &sid_change, paste_bytes(v, false), kind);
        })
        .on_paste_text(move |app: &mut App, pasted: &str| {
            let Some(tab) = app.terminal.tab_by_id(&sid_paste) else {
                return String::new();
            };
            let kind = kind_for(tab);
            let at_prompt = !raw_mode(tab);
            match pty::inspect_paste(pasted, &app.shell.terminal_security_prefs.paste, at_prompt) {
                pty::PasteVerdict::Allow(safe) => {
                    actions::typed(app, &sid_paste);
                    paste_to_pty(app, &sid_paste, safe, kind);
                }
                pty::PasteVerdict::Confirm { reason, sanitized } => {
                    app.toast(
                        weft::kit::Tone::Warning,
                        app.format(
                            "terminal.paste_held",
                            &[("reason", &reason), ("count", &sanitized.len())],
                        ),
                    );
                }
            }
            String::new()
        })
        .on_key_with(move |app: &mut App, act: &mut Act, ev: &KeyEvent| {
            if ev.mods.cmd && !ev.mods.ctrl && !ev.mods.alt {
                // The key came to this pane: its session is the one to copy or scroll.
                app.terminal.make_current(of.0);
                let key = ev.key.to_ascii_lowercase();
                match (key.as_str(), ev.mods.shift) {
                    // Cmd+Shift+C copies everything the screen shows; Cmd+C what is selected.
                    ("c", true) => actions::copy_active_output(app, act),
                    ("c", false) => act.copy_selection(),
                    ("arrowup", false) => actions::jump_prompt(app, act, false),
                    ("arrowdown", false) => actions::jump_prompt(app, act, true),
                    _ => return false,
                }
                return true;
            }
            // The refused command's reason has been read: the next command or Escape ends it.
            if ["enter", "escape"]
                .iter()
                .any(|k| ev.key.eq_ignore_ascii_case(k))
            {
                app.terminal.paste_blocked = None;
            }
            let Some(tab) = app.terminal.tab_by_id(&sid_keys) else {
                return false;
            };
            let kind = kind_for(tab);
            match raw_key_bytes(ev, tab.screen.application_cursor()) {
                Some(bytes) => {
                    actions::typed(app, &sid_keys);
                    write_bytes_to_pty(app, &sid_keys, bytes, kind);
                    true
                }
                None => false,
            }
        })
        .align_self(Align::Start)
}

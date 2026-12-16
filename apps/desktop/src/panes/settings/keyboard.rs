//! The Keyboard section: keymap presets, platform modifier rules, Secure Keyboard Entry,
//! global hotkeys, and customizable topic-grouped shortcuts with inline rebind, unbind,
//! conflict detection, and defaults reset.

use std::collections::BTreeMap;

use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row};

use super::page::{self, Group, Named, Row, footer, status_text};
use super::prefs::{load_kv_json, save_kv_json};
use crate::App;
use crate::shell::keymap::{
    BindingSource, KEYBOARD_PREFS_KV, KeySequence, KeyTopic, KeybindOverride, KeyboardPrefs,
    KeymapPreset, OptionAsAlt, ResolvedKeymap, SecureKeyboardMode,
};
use crate::ui::{self, Kind, Size, Tokens, space, text};

#[derive(Debug, Default)]
pub(super) struct KeyboardState {
    pub loaded: bool,
    pub prefs: KeyboardPrefs,
    pub saved: Option<KeyboardPrefs>,
    pub saving: bool,
    pub editing_id: Option<String>,
    pub edit_draft: String,
    pub edit_error: Option<String>,
}

impl KeyboardState {
    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

pub(super) fn load(app: &mut App) {
    if app.scope.keyboard.loaded {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.scope.keyboard.loaded = true;
        app.scope.keyboard.saved = Some(app.scope.keyboard.prefs.clone());
        return;
    };
    app.scope.keyboard.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                load_kv_json::<KeyboardPrefs>(&host.store, KEYBOARD_PREFS_KV)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(prefs) => {
                app.shell.keyboard_prefs = prefs.clone();
                app.scope.keyboard.prefs = prefs.clone();
                app.scope.keyboard.saved = Some(prefs);
            }
            Err(e) => app.toast(Tone::Danger, format!("Keyboard settings: {e}")),
        },
    );
}

fn save(app: &mut App) {
    if app.scope.keyboard.saving {
        return;
    }
    let prefs = app.scope.keyboard.prefs.clone();
    if let Err(err) = prefs.validate() {
        app.scope.keyboard.edit_error = Some(err.clone());
        app.toast(Tone::Danger, format!("Keyboard settings: {err}"));
        return;
    }
    app.scope.keyboard.edit_error = None;
    app.shell.keyboard_prefs = prefs.clone();
    let Some(host) = app.host.clone() else {
        app.scope.keyboard.saved = Some(prefs);
        return;
    };
    app.scope.keyboard.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_kv_json(&host.store, KEYBOARD_PREFS_KV, &prefs)?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.keyboard.saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.keyboard.saved = Some(prefs);
                    app.toast(Tone::Success, "Keyboard settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Keyboard settings not saved: {e}")),
            }
        },
    );
}

fn apply_inline_bind(app: &mut App, cmd_id: &str) {
    let raw = app.scope.keyboard.edit_draft.trim().to_string();
    match KeySequence::parse(&raw) {
        Ok(seq) => {
            app.scope.keyboard.prefs.overrides.insert(
                cmd_id.to_string(),
                KeybindOverride::Bind(seq.format_canonical()),
            );
            app.scope.keyboard.editing_id = None;
            app.scope.keyboard.edit_draft.clear();
            app.scope.keyboard.edit_error = None;
        }
        Err(err) => {
            app.scope.keyboard.edit_error = Some(err);
        }
    }
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group> {
    let kb = &app.scope.keyboard;
    let p = &kb.prefs;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let resolved = ResolvedKeymap::resolve(p, &BTreeMap::new());

    let preset_rows = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "kb-preset",
                label: "Keymap preset",
                help: "Layer another keyboard convention over Penta's defaults.",
            },
            &KeymapPreset::ALL.map(|pr| (pr, pr.label())),
            p.preset,
            |s, _, v| s.scope.keyboard.prefs.preset = v,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-kb-prefix",
            "Prefix chord",
            "Leader key pressed before commands in the Prefix preset (for example Ctrl+B).",
            ui::field(
                cx,
                "settings-kb-prefix",
                "Prefix chord",
                p.prefix_chord.clone(),
            )
            .placeholder("Ctrl+B")
            .on_change(|s: &mut App, _, v| s.scope.keyboard.prefs.prefix_chord = v)
            .build(cx)
            .w(180.0),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "kb-option-alt",
                label: "Option as Alt",
                help: "Which Option keys send Meta/Alt escape codes to terminal programs.",
            },
            &OptionAsAlt::ALL.map(|o| (o, o.label())),
            p.option_as_alt,
            |s, _, v| s.scope.keyboard.prefs.option_as_alt = v,
        ),
        page::switch(
            cx,
            "kb-swap-ctrl-cmd",
            "Swap Ctrl and Cmd",
            "Match a keyboard whose Control and Command keys are remapped at the OS level.",
            p.swap_ctrl_cmd,
            |s, _, on| s.scope.keyboard.prefs.swap_ctrl_cmd = on,
        ),
        page::switch(
            cx,
            "kb-ime-terminals",
            "Input method in terminals",
            "Enable IME composition for CJK and accented characters inside terminal panes.",
            p.ime_in_terminals,
            |s, _, on| s.scope.keyboard.prefs.ime_in_terminals = on,
        ),
        page::switch(
            cx,
            "kb-ime-editors",
            "Input method in editors",
            "Enable IME composition in code, notes, and request editors.",
            p.ime_in_editors,
            |s, _, on| s.scope.keyboard.prefs.ime_in_editors = on,
        ),
    ];

    let security_rows = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "kb-secure-entry",
                label: "Secure keyboard entry",
                help: "Prevent other apps from observing keystrokes during password prompts or always.",
            },
            &SecureKeyboardMode::ALL.map(|m| (m, m.label())),
            p.secure_keyboard_entry,
            |s, _, v| s.scope.keyboard.prefs.secure_keyboard_entry = v,
        ),
        page::switch(
            cx,
            "kb-secure-lock",
            "Show secure entry lock",
            "Display a lock indicator in the focused pane header while secure keyboard entry is active.",
            p.show_secure_lock_indicator,
            |s, _, on| s.scope.keyboard.prefs.show_secure_lock_indicator = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-kb-global-hotkey",
            "Global show/hide hotkey",
            "Chord that brings Penta to the front from any application (leave blank to disable).",
            ui::field(
                cx,
                "settings-kb-global-hotkey",
                "Global hotkey",
                p.global_toggle_hotkey.clone(),
            )
            .placeholder("Alt+Shift+P")
            .on_change(|s: &mut App, _, v| s.scope.keyboard.prefs.global_toggle_hotkey = v)
            .build(cx)
            .w(180.0),
        ),
        Row::auto(
            cx,
            size,
            "settings-row-kb-quick-hotkey",
            "Quick terminal hotkey",
            "Global chord that toggles the overlay quick terminal (leave blank to disable).",
            ui::field(
                cx,
                "settings-kb-quick-hotkey",
                "Quick terminal hotkey",
                p.quick_terminal_hotkey.clone(),
            )
            .placeholder("Ctrl+`")
            .on_change(|s: &mut App, _, v| s.scope.keyboard.prefs.quick_terminal_hotkey = v)
            .build(cx)
            .w(180.0),
        ),
        page::switch(
            cx,
            "kb-quick-hide-blur",
            "Hide quick terminal on blur",
            "Clicking another window dismisses the overlay quick terminal.",
            p.quick_terminal_hide_on_blur,
            |s, _, on| s.scope.keyboard.prefs.quick_terminal_hide_on_blur = on,
        ),
    ];

    let mut out = vec![
        Group::new("Preset and modifiers", preset_rows),
        Group::new("Security and global hotkeys", security_rows),
    ];

    for topic in KeyTopic::ALL {
        let mut rows = Vec::new();
        for binding in resolved.bindings.iter().filter(|b| b.topic == topic) {
            let cmd_id = binding.id.clone();
            let chord_text = binding
                .sequence
                .as_ref()
                .map(|s| s.format_canonical())
                .unwrap_or_else(|| "Unbound".to_string());
            let sym_text = binding
                .sequence
                .as_ref()
                .map(|s| s.format_symbols())
                .unwrap_or_else(|| "Unbound".to_string());
            let is_modified =
                matches!(binding.source, BindingSource::User | BindingSource::Unbound);
            let is_conflict = resolved.has_conflict(&binding.id);
            let is_editing = kb.editing_id.as_deref() == Some(binding.id.as_str());

            let control = if is_editing {
                let save_id = cmd_id.clone();
                let submit_id = cmd_id.clone();
                let mut box_col = col().w_full().gap(space::XS).child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(
                            ui::field(
                                cx,
                                &format!("settings-kb-edit-{}", cmd_id),
                                "Shortcut chord",
                                kb.edit_draft.clone(),
                            )
                            .placeholder("Cmd+Shift+K or Ctrl+B C")
                            .on_change(|s: &mut App, _, v| {
                                s.scope.keyboard.edit_draft = v;
                                s.scope.keyboard.edit_error = None;
                            })
                            .on_submit(move |s: &mut App, _| apply_inline_bind(s, &submit_id))
                            .build(cx)
                            .grow(1.0)
                            .min_w(0.0),
                        )
                        .child(
                            ui::button(
                                cx,
                                &format!("settings-kb-apply-{}", cmd_id),
                                "Apply",
                                Kind::Primary,
                            )
                            .on_press(move |s: &mut App, _| apply_inline_bind(s, &save_id))
                            .build(cx),
                        )
                        .child(
                            ui::button(
                                cx,
                                &format!("settings-kb-cancel-{}", cmd_id),
                                "Cancel",
                                Kind::Quiet,
                            )
                            .on_press(|s: &mut App, _| {
                                s.scope.keyboard.editing_id = None;
                                s.scope.keyboard.edit_error = None;
                            })
                            .build(cx),
                        ),
                );
                if let Some(ref err) = kb.edit_error {
                    box_col = box_col.child(
                        text::caption(t, err.clone())
                            .color(t.colors.danger)
                            .max_lines(2),
                    );
                }
                Row::stacked(
                    cx,
                    &format!("settings-shortcut-{}", cmd_id),
                    &binding.label,
                    format!(
                        "Scope: {} (default {}).",
                        binding.scope.label(),
                        binding.default_chord
                    ),
                    box_col,
                )
                .also(&chord_text)
                .also(&sym_text)
                .also(&cmd_id)
            } else {
                let edit_id = cmd_id.clone();
                let edit_seed = if binding.sequence.is_some() {
                    chord_text.clone()
                } else {
                    binding.default_chord.clone()
                };
                let unbind_id = cmd_id.clone();
                let reset_id = cmd_id.clone();
                let mut trailing = row().gap(space::SM).align(Align::Center);
                if is_conflict {
                    trailing = trailing.child(ui::tag(cx, "Conflict", Tone::Danger));
                } else if is_modified {
                    trailing = trailing.child(ui::tag(cx, "Edited", Tone::Accent));
                }
                trailing = trailing.child(ui::key_hint(cx, [sym_text.as_str()])).child(
                    ui::icon_button(
                        cx,
                        &format!("settings-kb-rebind-{}", cmd_id),
                        "Edit shortcut",
                        Builtin::Pencil,
                    )
                    .on_press(move |s: &mut App, _| {
                        s.scope.keyboard.editing_id = Some(edit_id.clone());
                        s.scope.keyboard.edit_draft = edit_seed.clone();
                        s.scope.keyboard.edit_error = None;
                    })
                    .build(cx),
                );
                if binding.sequence.is_some() {
                    trailing = trailing.child(
                        ui::icon_button(
                            cx,
                            &format!("settings-kb-unbind-{}", cmd_id),
                            "Unbind shortcut",
                            Builtin::Close,
                        )
                        .on_press(move |s: &mut App, _| {
                            s.scope
                                .keyboard
                                .prefs
                                .overrides
                                .insert(unbind_id.clone(), KeybindOverride::Unbind);
                        })
                        .build(cx),
                    );
                }
                if is_modified {
                    trailing = trailing.child(
                        ui::icon_button(
                            cx,
                            &format!("settings-kb-reset-{}", cmd_id),
                            "Reset to default",
                            Builtin::Refresh,
                        )
                        .on_press(move |s: &mut App, _| {
                            s.scope.keyboard.prefs.overrides.remove(&reset_id);
                        })
                        .build(cx),
                    );
                }
                Row::auto(
                    cx,
                    size,
                    &format!("settings-shortcut-{}", cmd_id),
                    &binding.label,
                    format!("Scope: {}", binding.scope.label()),
                    trailing,
                )
                .also(&chord_text)
                .also(&sym_text)
                .also(&cmd_id)
            };
            rows.push(control);
        }
        if !rows.is_empty() {
            let mut group = Group::new(topic.label(), rows);
            if topic == KeyTopic::WindowAndPalette && !resolved.conflicts.is_empty() {
                group = group.notes([format!(
                    "{} shortcut conflict(s) detected across overlapping scopes.",
                    resolved.conflicts.len()
                )]);
            }
            out.push(group);
        }
    }

    out
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let kb = &app.scope.keyboard;
    let dirty = kb.dirty();
    let has_custom = kb.prefs != KeyboardPrefs::default();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-keyboard-status",
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-keyboard-restore",
                "Restore defaults",
                Kind::Quiet,
            )
            .icon(Builtin::Refresh)
            .disabled(!has_custom)
            .on_press(|s: &mut App, _| {
                s.scope.keyboard.prefs = KeyboardPrefs::default();
                s.scope.keyboard.editing_id = None;
                s.scope.keyboard.edit_error = None;
            })
            .build(cx),
            ui::button(cx, "settings-keyboard-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .loading(kb.saving)
                .on_press(|s: &mut App, _| save(s))
                .build(cx),
        ],
    ))
}

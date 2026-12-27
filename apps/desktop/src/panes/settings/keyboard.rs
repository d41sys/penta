//! The Keyboard section: keymap presets, platform modifier rules, Secure Keyboard Entry,
//! global hotkeys, and customizable topic-grouped shortcuts with inline rebind, unbind,
//! conflict detection, and defaults reset.

use std::collections::BTreeMap;

use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row};

use crate::App;
use crate::shell::keymap::{
    BindingSource, GROUP, KeyScope, KeySequence, KeyTopic, KeybindOverride, KeyboardPrefs,
    KeymapPreset, OptionAsAlt, ResolvedKeymap, SecureKeyboardMode,
};
use settings_ui::page::{self, Group, Named, Row, footer, status_text};
use ui::{self, Kind, Size, Tokens, space, text};

#[derive(Debug, Default)]
pub(super) struct KeyboardState {
    pub prefs: KeyboardPrefs,
    pub saved: Option<KeyboardPrefs>,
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

/// Start the draft from what the settings file says, once.
pub(super) fn load(app: &mut App) {
    if app.scope.keyboard.saved.is_some() {
        return;
    }
    let prefs = app.shell.keyboard_prefs.clone();
    app.scope.keyboard.prefs = prefs.clone();
    app.scope.keyboard.saved = Some(prefs);
}

fn save(app: &mut App) {
    let prefs = app.scope.keyboard.prefs.clone();
    if let Err(err) = prefs.validate() {
        app.scope.keyboard.edit_error = Some(err.clone());
        app.toast(
            Tone::Danger,
            app.format("settings.keyboard.keyboard_settings", &[("err", &err)]),
        );
        return;
    }
    app.scope.keyboard.edit_error = None;
    if !app.save_setting(GROUP, &prefs) {
        return;
    }
    app.shell.keyboard_prefs = prefs.clone();
    app.scope.keyboard.saved = Some(prefs);
    app.toast(
        Tone::Success,
        app.text("settings.keyboard.keyboard_settings_saved"),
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

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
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
                label: cx.text("settings.keyboard.keymap_preset"),
                help: cx.text("settings.keyboard.layer_another_keyboard_convention_ov"),
            },
            &KeymapPreset::ALL.map(|pr| (pr, super::word(cx, pr.label()))),
            p.preset,
            |s: &mut App, _, v| s.scope.keyboard.prefs.preset = v,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-kb-prefix",
            cx.text("settings.keyboard.prefix_chord"),
            cx.text("settings.keyboard.leader_key_pressed_before_commands"),
            ui::field(
                cx,
                "settings-kb-prefix",
                cx.text("settings.keyboard.prefix_chord"),
                p.prefix_chord.clone(),
            )
            .placeholder(cx.text("settings.keyboard.ctrl_b"))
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
                label: cx.text("settings.keyboard.option_as_alt"),
                help: cx.text("settings.keyboard.which_option_keys_send_meta"),
            },
            &OptionAsAlt::ALL.map(|o| (o, super::word(cx, o.label()))),
            p.option_as_alt,
            |s: &mut App, _, v| s.scope.keyboard.prefs.option_as_alt = v,
        ),
        page::switch(
            cx,
            "kb-swap-ctrl-cmd",
            cx.text("settings.keyboard.swap_ctrl_and_cmd"),
            cx.text("settings.keyboard.match_keyboard_whose_control_and"),
            p.swap_ctrl_cmd,
            |s: &mut App, _, on| s.scope.keyboard.prefs.swap_ctrl_cmd = on,
        ),
        page::switch(
            cx,
            "kb-ime-terminals",
            cx.text("settings.keyboard.input_method_in_terminals"),
            cx.text("settings.keyboard.enable_ime_composition_for_cjk"),
            p.ime_in_terminals,
            |s: &mut App, _, on| s.scope.keyboard.prefs.ime_in_terminals = on,
        ),
        page::switch(
            cx,
            "kb-ime-editors",
            cx.text("settings.keyboard.input_method_in_editors"),
            cx.text("settings.keyboard.enable_ime_composition_in_code"),
            p.ime_in_editors,
            |s: &mut App, _, on| s.scope.keyboard.prefs.ime_in_editors = on,
        ),
    ];

    let security_rows = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "kb-secure-entry",
                label: cx.text("settings.keyboard.secure_keyboard_entry"),
                help: cx.text("settings.keyboard.prevent_other_apps_from_observing"),
            },
            &SecureKeyboardMode::ALL.map(|m| (m, super::word(cx, m.label()))),
            p.secure_keyboard_entry,
            |s: &mut App, _, v| s.scope.keyboard.prefs.secure_keyboard_entry = v,
        ),
        page::switch(
            cx,
            "kb-secure-lock",
            cx.text("settings.keyboard.show_secure_entry_lock"),
            cx.text("settings.keyboard.display_lock_indicator_in_focused"),
            p.show_secure_lock_indicator,
            |s: &mut App, _, on| s.scope.keyboard.prefs.show_secure_lock_indicator = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-kb-global-hotkey",
            cx.text("settings.keyboard.global_show_hide_hotkey"),
            cx.text("settings.keyboard.chord_that_brings_penta_to"),
            ui::field(
                cx,
                "settings-kb-global-hotkey",
                cx.text("settings.keyboard.global_hotkey"),
                p.global_toggle_hotkey.clone(),
            )
            .placeholder(cx.text("settings.keyboard.alt_shift_p"))
            .on_change(|s: &mut App, _, v| s.scope.keyboard.prefs.global_toggle_hotkey = v)
            .build(cx)
            .w(180.0),
        ),
        Row::auto(
            cx,
            size,
            "settings-row-kb-quick-hotkey",
            cx.text("settings.keyboard.quick_terminal_hotkey"),
            cx.text("settings.keyboard.global_chord_that_toggles_overlay"),
            ui::field(
                cx,
                "settings-kb-quick-hotkey",
                cx.text("settings.keyboard.quick_terminal_hotkey"),
                p.quick_terminal_hotkey.clone(),
            )
            .placeholder(cx.text("settings.keyboard.ctrl"))
            .on_change(|s: &mut App, _, v| s.scope.keyboard.prefs.quick_terminal_hotkey = v)
            .build(cx)
            .w(180.0),
        ),
        page::switch(
            cx,
            "kb-quick-hide-blur",
            cx.text("settings.keyboard.hide_quick_terminal_on_blur"),
            cx.text("settings.keyboard.clicking_another_window_dismisses_ov"),
            p.quick_terminal_hide_on_blur,
            |s: &mut App, _, on| s.scope.keyboard.prefs.quick_terminal_hide_on_blur = on,
        ),
    ];

    let mut out = vec![
        Group::new(
            cx.text("settings.keyboard.preset_and_modifiers"),
            preset_rows,
        ),
        Group::new(
            cx.text("settings.keyboard.security_and_global_hotkeys"),
            security_rows,
        ),
    ];

    for topic in KeyTopic::ALL {
        let mut rows = Vec::new();
        for binding in resolved.bindings.iter().filter(|b| b.topic == topic) {
            let cmd_id = binding.id.clone();
            let chord_text = binding
                .sequence
                .as_ref()
                .map(|s| s.format_canonical())
                .unwrap_or_else(|| cx.text("settings.keyboard.unbound").to_string());
            let sym_text = binding
                .sequence
                .as_ref()
                .map(|s| s.format_symbols())
                .unwrap_or_else(|| cx.text("settings.keyboard.unbound").to_string());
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
                                cx.text("settings.keyboard.shortcut_chord"),
                                kb.edit_draft.clone(),
                            )
                            .placeholder(cx.text("settings.keyboard.cmd_shift_k_or_ctrl"))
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
                                cx.text("settings.keyboard.apply"),
                                Kind::Primary,
                            )
                            .on_press(move |s: &mut App, _| apply_inline_bind(s, &save_id))
                            .build(cx),
                        )
                        .child(
                            ui::button(
                                cx,
                                &format!("settings-kb-cancel-{}", cmd_id),
                                cx.text("settings.keyboard.cancel"),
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
                    super::word(cx, &binding.label),
                    cx.format(
                        "settings.keyboard.scope_default_2",
                        &[
                            ("label", &super::word(cx, binding.scope.label())),
                            ("default_chord", &binding.default_chord),
                        ],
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
                    trailing = trailing.child(ui::tag(
                        cx,
                        cx.text("settings.keyboard.conflict"),
                        Tone::Danger,
                    ));
                } else if is_modified {
                    trailing = trailing.child(ui::tag(
                        cx,
                        cx.text("settings.keyboard.edited"),
                        Tone::Accent,
                    ));
                }
                trailing = trailing.child(ui::key_hint(cx, [sym_text.as_str()])).child(
                    ui::icon_button(
                        cx,
                        &format!("settings-kb-rebind-{}", cmd_id),
                        cx.text("settings.keyboard.edit_shortcut"),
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
                            cx.text("settings.keyboard.unbind_shortcut"),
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
                            cx.text("settings.keyboard.reset_to_default"),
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
                    super::word(cx, &binding.label),
                    // Only a scope that is not the window's own is worth saying.
                    match binding.scope {
                        KeyScope::Global => String::new(),
                        scope => cx.format(
                            "settings.keyboard.scope",
                            &[("label", &super::word(cx, scope.label()))],
                        ),
                    },
                    trailing,
                )
                .also(&chord_text)
                .also(&sym_text)
                .also(&cmd_id)
            };
            rows.push(control);
        }
        if !rows.is_empty() {
            let mut group = Group::new(super::word(cx, topic.label()), rows);
            if topic == KeyTopic::WindowAndPalette && !resolved.conflicts.is_empty() {
                group = group.notes([cx.plural(
                    "settings.keyboard.conflicts",
                    resolved.conflicts.len() as f64,
                    &[("count", &(resolved.conflicts.len()))],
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
            if dirty {
                cx.text("settings.keyboard.unsaved_changes")
            } else {
                cx.text("settings.keyboard.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-keyboard-restore",
                cx.text("settings.keyboard.restore_defaults"),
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
            ui::button(
                cx,
                "settings-keyboard-save",
                cx.text("settings.keyboard.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .on_press(|s: &mut App, _| save(s))
            .build(cx),
        ],
    ))
}

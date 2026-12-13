//! Workbench settings pages: General (01), Terminal (03), Keyboard (04), and Programs (05).

use weft::kit::{Switch, Tone};
use weft::{Align, Builtin, Cx, El, col, el, row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Kind, Size, Tokens, space, text};

use super::prefs::{
    ChatLayout, CursorShape, DiffLayout, GENERAL_PREFS_KV, GLOBAL_HOTKEY_PRESETS, GeneralPrefs,
    KEYBOARD_PREFS_KV, KeyboardPrefs, LinkClickBehavior, PROGRAMS_PREFS_KV, ProgramsPrefs,
    SCROLLBACK_CHOICES, TAB_WIDTH_CHOICES, TERMINAL_FONT_DEFAULT, TERMINAL_FONT_MAX,
    TERMINAL_FONT_MIN, TERMINAL_PREFS_KV, TerminalPrefs, load_kv_json, save_kv_json,
    validate_shell_setting,
};
use super::{footer, list, setting, stacked, status_text};

#[derive(Debug, Default)]
pub(super) struct WorkbenchState {
    pub general_loaded: bool,
    pub general: GeneralPrefs,
    pub general_saved: Option<GeneralPrefs>,
    pub general_saving: bool,
    pub shell_status: Option<Result<Option<String>, String>>,

    pub terminal_loaded: bool,
    pub terminal: TerminalPrefs,
    pub terminal_saved: Option<TerminalPrefs>,
    pub terminal_saving: bool,

    pub keyboard_loaded: bool,
    pub keyboard: KeyboardPrefs,
    pub keyboard_saved: Option<KeyboardPrefs>,
    pub keyboard_saving: bool,
    pub hotkey_open: bool,

    pub programs_loaded: bool,
    pub programs: ProgramsPrefs,
    pub programs_saved: Option<ProgramsPrefs>,
    pub programs_saving: bool,
}

impl WorkbenchState {
    fn general_dirty(&self) -> bool {
        self.general_saved
            .as_ref()
            .is_some_and(|saved| *saved != self.general)
    }

    fn terminal_dirty(&self) -> bool {
        self.terminal_saved
            .as_ref()
            .is_some_and(|saved| *saved != self.terminal)
    }

    fn keyboard_dirty(&self) -> bool {
        self.keyboard_saved
            .as_ref()
            .is_some_and(|saved| *saved != self.keyboard)
    }

    fn programs_dirty(&self) -> bool {
        self.programs_saved
            .as_ref()
            .is_some_and(|saved| *saved != self.programs)
    }
}

// ---- Loaders & Savers ---------------------------------------------------------------------

pub(super) fn load_general(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.workbench.general_loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let prefs: GeneralPrefs = load_kv_json(&host.store, GENERAL_PREFS_KV)?;
                let shell_check = validate_shell_setting(&prefs.shell);
                Ok::<_, String>((prefs, shell_check))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((prefs, shell_check)) => {
                app.scope.workbench.general = prefs.clone();
                app.scope.workbench.general_saved = Some(prefs);
                app.scope.workbench.shell_status = Some(shell_check);
            }
            Err(e) => app.toast(Tone::Danger, format!("General preferences: {e}")),
        },
    );
}

fn save_general(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workbench.general_saving {
        return;
    }
    let prefs = app.scope.workbench.general.clone();
    let check = validate_shell_setting(&prefs.shell);
    app.scope.workbench.shell_status = Some(check.clone());
    if let Err(err) = check {
        app.toast(Tone::Danger, format!("Shell not saved: {err}"));
        return;
    }
    app.scope.workbench.general_saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_kv_json(&host.store, GENERAL_PREFS_KV, &prefs)?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workbench.general_saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.workbench.general_saved = Some(prefs);
                    app.toast(Tone::Success, "General settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("General settings not saved: {e}")),
            }
        },
    );
}

pub(super) fn load_terminal(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.workbench.terminal_loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                load_kv_json::<TerminalPrefs>(&host.store, TERMINAL_PREFS_KV)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(prefs) => {
                app.scope.workbench.terminal = prefs.clone();
                app.scope.workbench.terminal_saved = Some(prefs);
            }
            Err(e) => app.toast(Tone::Danger, format!("Terminal preferences: {e}")),
        },
    );
}

fn save_terminal(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workbench.terminal_saving {
        return;
    }
    let prefs = app.scope.workbench.terminal.clone();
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
                    app.toast(Tone::Success, "Terminal settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Terminal settings not saved: {e}")),
            }
        },
    );
}

pub(super) fn load_keyboard(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.workbench.keyboard_loaded = true;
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
                app.scope.workbench.keyboard = prefs.clone();
                app.scope.workbench.keyboard_saved = Some(prefs);
            }
            Err(e) => app.toast(Tone::Danger, format!("Keyboard preferences: {e}")),
        },
    );
}

fn save_keyboard(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workbench.keyboard_saving {
        return;
    }
    let prefs = app.scope.workbench.keyboard.clone();
    app.scope.workbench.keyboard_saving = true;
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
            app.scope.workbench.keyboard_saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.workbench.keyboard_saved = Some(prefs);
                    app.toast(Tone::Success, "Keyboard settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Keyboard settings not saved: {e}")),
            }
        },
    );
}

pub(super) fn load_programs(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.workbench.programs_loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                load_kv_json::<ProgramsPrefs>(&host.store, PROGRAMS_PREFS_KV)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(prefs) => {
                app.scope.workbench.programs = prefs.clone();
                app.scope.workbench.programs_saved = Some(prefs);
            }
            Err(e) => app.toast(Tone::Danger, format!("Programs preferences: {e}")),
        },
    );
}

fn save_programs(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workbench.programs_saving {
        return;
    }
    let prefs = app.scope.workbench.programs.clone();
    app.scope.workbench.programs_saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_kv_json(&host.store, PROGRAMS_PREFS_KV, &prefs)?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workbench.programs_saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.workbench.programs_saved = Some(prefs);
                    app.toast(Tone::Success, "Programs settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Programs settings not saved: {e}")),
            }
        },
    );
}

// ---- Shared segmented helper --------------------------------------------------------------

fn pref_segmented<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    key: &str,
    label: &str,
    choices: &[(T, &'static str)],
    now: T,
    set: fn(&mut WorkbenchState, T),
) -> El<App> {
    let values: Vec<T> = choices.iter().map(|(v, _)| *v).collect();
    let open = app.shell.overflow.as_deref() == Some(key);
    let menu = key.to_string();
    let size = app.pane_size(cx, Pane::Settings);
    ui::segmented(key, label, choices.iter().map(|(_, l)| *l))
        .selected(values.iter().position(|v| *v == now))
        .fold(size, open, move |s, o| {
            s.shell.overflow = o.then(|| menu.clone());
        })
        .on_select(move |s: &mut App, _, i| {
            if let Some(&v) = values.get(i) {
                set(&mut s.scope.workbench, v);
            }
        })
        .build(cx)
}

// ---- 01 · General -------------------------------------------------------------------------

pub(super) fn general_page(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let wb = &app.scope.workbench;
    let p = &wb.general;

    let shell_note = match &wb.shell_status {
        Some(Ok(Some(resolved))) => row()
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(ui::tag(cx, "Valid", Tone::Success))
            .child(
                text::data_muted(t, resolved.clone())
                    .key("settings-general-shell-resolved")
                    .tooltip(resolved.clone())
                    .grow(1.0)
                    .min_w(0.0),
            ),
        Some(Ok(None)) => row()
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(ui::tag(cx, "Default", Tone::Neutral))
            .child(
                text::label(t, "Uses your login shell.")
                    .key("settings-general-shell-resolved")
                    .tooltip("Uses your login shell.")
                    .grow(1.0)
                    .min_w(0.0),
            ),
        Some(Err(err)) => row()
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(ui::tag(cx, "Invalid", Tone::Danger))
            .child(
                text::label(t, err.clone())
                    .key("settings-general-shell-resolved")
                    .color(t.colors.danger)
                    .tooltip(err.clone())
                    .grow(1.0)
                    .min_w(0.0),
            ),
        None => el(),
    };

    let shell_body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            ui::field(
                cx,
                "settings-general-shell",
                "Shell command",
                p.shell.clone(),
            )
            .placeholder("/bin/zsh -l")
            .on_change(|s: &mut App, _, v| {
                s.scope.workbench.shell_status = Some(validate_shell_setting(&v));
                s.scope.workbench.general.shell = v;
            })
            .on_submit(|s: &mut App, _| save_general(s))
            .build(cx)
            .w_full(),
        )
        .child(shell_note);

    let folder_field = ui::field(
        cx,
        "settings-general-folder",
        "Start folder",
        p.start_folder.clone(),
    )
    .placeholder("~/engagements")
    .on_change(|s: &mut App, _, v| s.scope.workbench.general.start_folder = v)
    .on_submit(|s: &mut App, _| save_general(s))
    .build(cx)
    .w_full();

    let dirty = wb.general_dirty();
    let status = if dirty {
        "Unsaved changes".to_string()
    } else if p.shell.trim().is_empty() {
        "Login shell".to_string()
    } else {
        p.shell.trim().to_string()
    };

    let rows = vec![
        stacked(
            "settings-row-general-shell",
            cx,
            "Shell",
            "Command line started for new terminal tabs. Validated without invoking a shell; leave blank to use your login shell.",
            shell_body,
        ),
        stacked(
            "settings-row-general-folder",
            cx,
            "Start folder",
            "Default working directory for new shells and workspace pickers. Leave blank to start in the active workspace folder.",
            folder_field,
        ),
        setting(
            "settings-row-general-confirm-close",
            cx,
            size,
            "Confirm on close",
            "Prompt before closing a window or tab with active terminals, proxy, or running scans.",
            Switch::new("settings-general-confirm-close", "Confirm on close")
                .hide_label()
                .on(p.confirm_on_close)
                .on_change(|s: &mut App, _, on| s.scope.workbench.general.confirm_on_close = on)
                .build(cx),
        ),
        setting(
            "settings-row-general-copy-select",
            cx,
            size,
            "Copy on select",
            "Copy highlighted text in terminals and inspectors to the clipboard automatically.",
            Switch::new("settings-general-copy-select", "Copy on select")
                .hide_label()
                .on(p.copy_on_select)
                .on_change(|s: &mut App, _, on| s.scope.workbench.general.copy_on_select = on)
                .build(cx),
        ),
        setting(
            "settings-row-general-link-click",
            cx,
            size,
            "Link click behavior",
            "What happens when you activate a URL inside logs, findings, or terminal output.",
            pref_segmented(
                app,
                cx,
                "settings-general-link-click",
                "Link click behavior",
                &LinkClickBehavior::ALL,
                p.link_click,
                |wb, v| wb.general.link_click = v,
            ),
        ),
        footer(
            cx,
            status_text(cx, "settings-general-status", status),
            vec![
                ui::button(cx, "settings-general-reset", "Reset defaults", Kind::Ghost)
                    .on_press(|s: &mut App, _| {
                        s.scope.workbench.general = GeneralPrefs::default();
                        s.scope.workbench.shell_status = Some(Ok(None));
                        save_general(s);
                    })
                    .build(cx),
                ui::button(cx, "settings-general-save", "Save", Kind::Primary)
                    .disabled(!dirty)
                    .loading(wb.general_saving)
                    .on_press(|s: &mut App, _| save_general(s))
                    .build(cx),
            ],
        ),
    ];
    list("settings-general", cx, rows)
}

// ---- 03 · Terminal ------------------------------------------------------------------------

fn terminal_font_size(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let px = app.scope.workbench.terminal.font_size;
    ui::controls(
        cx,
        [
            ui::button(cx, "settings-term-font-default", "Default", Kind::Ghost)
                .disabled(px == TERMINAL_FONT_DEFAULT)
                .on_press(|s: &mut App, _| {
                    s.scope.workbench.terminal.font_size = TERMINAL_FONT_DEFAULT;
                })
                .build(cx),
            ui::icon_button(cx, "settings-term-font-down", "Smaller", Builtin::Minus)
                .disabled(px <= TERMINAL_FONT_MIN)
                .on_press(|s: &mut App, _| {
                    s.scope.workbench.terminal.font_size = s
                        .scope
                        .workbench
                        .terminal
                        .font_size
                        .saturating_sub(1)
                        .clamp(TERMINAL_FONT_MIN, TERMINAL_FONT_MAX);
                })
                .build(cx),
            text::figure(t, format!("{px}px"))
                .key("settings-term-font-size")
                .color(t.colors.text_strong)
                .w(space::XXL + space::LG),
            ui::icon_button(cx, "settings-term-font-up", "Larger", Builtin::Plus)
                .disabled(px >= TERMINAL_FONT_MAX)
                .on_press(|s: &mut App, _| {
                    s.scope.workbench.terminal.font_size = s
                        .scope
                        .workbench
                        .terminal
                        .font_size
                        .saturating_add(1)
                        .clamp(TERMINAL_FONT_MIN, TERMINAL_FONT_MAX);
                })
                .build(cx),
        ],
    )
}

pub(super) fn terminal_page(app: &App, cx: &Cx, size: Size) -> El<App> {
    let wb = &app.scope.workbench;
    let p = &wb.terminal;
    let dirty = wb.terminal_dirty();
    let status = if dirty {
        "Unsaved changes".to_string()
    } else {
        format!("{}px, {} lines", p.font_size, p.scrollback_lines)
    };

    let rows = vec![
        setting(
            "settings-row-term-font",
            cx,
            size,
            "Terminal font size",
            "Monospace size used inside PTY sessions. Default is 13 px.",
            terminal_font_size(app, cx),
        ),
        setting(
            "settings-row-term-scrollback",
            cx,
            size,
            "Scrollback limit",
            "Maximum buffered output lines retained per terminal session.",
            pref_segmented(
                app,
                cx,
                "settings-term-scrollback",
                "Scrollback limit",
                &SCROLLBACK_CHOICES,
                p.scrollback_lines,
                |wb, v| wb.terminal.scrollback_lines = v,
            ),
        ),
        setting(
            "settings-row-term-cursor",
            cx,
            size,
            "Cursor shape",
            "Cursor glyph drawn at the active terminal cell.",
            pref_segmented(
                app,
                cx,
                "settings-term-cursor",
                "Cursor shape",
                &CursorShape::ALL,
                p.cursor_shape,
                |wb, v| wb.terminal.cursor_shape = v,
            ),
        ),
        setting(
            "settings-row-term-bell",
            cx,
            size,
            "Visual bell",
            "Flash the terminal header instead of playing a system beep on BEL.",
            Switch::new("settings-term-bell", "Visual bell")
                .hide_label()
                .on(p.visual_bell)
                .on_change(|s: &mut App, _, on| s.scope.workbench.terminal.visual_bell = on)
                .build(cx),
        ),
        setting(
            "settings-row-term-paste-confirm",
            cx,
            size,
            "Confirm risky paste",
            "Ask for confirmation before pasting multi-line commands or shell metacharacters.",
            Switch::new("settings-term-paste-confirm", "Confirm risky paste")
                .hide_label()
                .on(p.confirm_risky_paste)
                .on_change(|s: &mut App, _, on| s.scope.workbench.terminal.confirm_risky_paste = on)
                .build(cx),
        ),
        setting(
            "settings-row-term-paste-sanitize",
            cx,
            size,
            "Sanitize control characters",
            "Strip escape sequences and non-printable control bytes from pasted clipboard text.",
            Switch::new(
                "settings-term-paste-sanitize",
                "Sanitize control characters",
            )
            .hide_label()
            .on(p.sanitize_paste_controls)
            .on_change(|s: &mut App, _, on| s.scope.workbench.terminal.sanitize_paste_controls = on)
            .build(cx),
        ),
        setting(
            "settings-row-term-native-prompt",
            cx,
            size,
            "Native prompt integration",
            "Emit OSC 133 command markers so terminal blocks show exit codes and timings.",
            Switch::new("settings-term-native-prompt", "Native prompt integration")
                .hide_label()
                .on(p.native_prompt)
                .on_change(|s: &mut App, _, on| s.scope.workbench.terminal.native_prompt = on)
                .build(cx),
        ),
        setting(
            "settings-row-term-completions",
            cx,
            size,
            "Native completions",
            "Offer inline command and path completions from the workspace context.",
            Switch::new("settings-term-completions", "Native completions")
                .hide_label()
                .on(p.native_completions)
                .on_change(|s: &mut App, _, on| s.scope.workbench.terminal.native_completions = on)
                .build(cx),
        ),
        footer(
            cx,
            status_text(cx, "settings-term-status", status),
            vec![
                ui::button(cx, "settings-term-reset", "Reset defaults", Kind::Ghost)
                    .on_press(|s: &mut App, _| {
                        s.scope.workbench.terminal = TerminalPrefs::default();
                        save_terminal(s);
                    })
                    .build(cx),
                ui::button(cx, "settings-term-save", "Save", Kind::Primary)
                    .disabled(!dirty)
                    .loading(wb.terminal_saving)
                    .on_press(|s: &mut App, _| save_terminal(s))
                    .build(cx),
            ],
        ),
    ];
    list("settings-terminal", cx, rows)
}

// ---- 04 · Keyboard ------------------------------------------------------------------------

const WORKSPACE_SHORTCUTS: [(&str, &str, &str); 15] = [
    ("⌘1", "HTTP History", "Open or focus the HTTP History pane"),
    ("⌘2", "Intercept", "Open or focus the live Intercept queue"),
    ("⌘3", "Repeater", "Open or focus the HTTP Repeater"),
    ("⌘4", "Findings", "Open or focus workspace Findings"),
    ("⌘5", "Attack Graph", "Open or focus the Attack Graph"),
    ("⌘6", "Agent", "Open or focus the AI Agent pane"),
    ("⌘7", "Tools", "Open or focus built-in security tools"),
    ("⌘8", "Notes", "Open or focus engagement Notes"),
    ("⌘T", "Terminal", "Open or focus the native PTY Terminal"),
    ("⌘,", "Settings", "Open workspace and workbench Settings"),
    ("⌘K", "Command palette", "Toggle the global command palette"),
    ("⌘W", "Close pane", "Close the focused pane or tab"),
    (
        "⌘F",
        "Search history",
        "Focus the search filter when History is visible",
    ),
    (
        "⌘⇧F",
        "Forward intercept",
        "Forward the held request in Intercept",
    ),
    (
        "⌘⇧X",
        "Drop intercept",
        "Drop the held request in Intercept",
    ),
];

pub(super) fn keyboard_page(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let wb = &app.scope.workbench;
    let p = &wb.keyboard;
    let dirty = wb.keyboard_dirty();

    let hotkey_idx = GLOBAL_HOTKEY_PRESETS
        .iter()
        .position(|k| *k == p.global_hotkey)
        .or(Some(0));

    let hotkey_select = ui::select("settings-keyboard-hotkey", "Global hotkey")
        .options(GLOBAL_HOTKEY_PRESETS)
        .selected(hotkey_idx)
        .open(wb.hotkey_open)
        .on_open(|s: &mut App, open| s.scope.workbench.hotkey_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some(&preset) = GLOBAL_HOTKEY_PRESETS.get(i) {
                s.scope.workbench.keyboard.global_hotkey = preset.to_string();
                if preset == "None" {
                    s.scope.workbench.keyboard.global_hotkey_enabled = false;
                }
            }
        })
        .build(cx);

    let mut shortcut_table = col().key("settings-keyboard-table").w_full().gap(space::SM);
    for (i, (chord, action, detail)) in WORKSPACE_SHORTCUTS.iter().enumerate() {
        shortcut_table = shortcut_table.child(
            row()
                .key(format!("settings-shortcut-{i}"))
                .w_full()
                .gap(tk.block)
                .align(Align::Center)
                .child(
                    row()
                        .w(space::XXL + space::LG)
                        .shrink(0.0)
                        .child(ui::key_hint(cx, [*chord])),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(text::body_strong(t, *action).tooltip(*action))
                        .child(text::label(t, *detail).tooltip(*detail)),
                ),
        );
    }

    let status = if dirty {
        "Unsaved changes".to_string()
    } else if p.global_hotkey_enabled {
        format!("Global hotkey: {}", p.global_hotkey)
    } else {
        format!("{} workspace shortcuts", WORKSPACE_SHORTCUTS.len())
    };

    let rows = vec![
        setting(
            "settings-row-keyboard-global",
            cx,
            size,
            "Enable global hotkey",
            "Bring Penta to the foreground from anywhere on the desktop.",
            Switch::new("settings-keyboard-global-toggle", "Enable global hotkey")
                .hide_label()
                .on(p.global_hotkey_enabled)
                .on_change(|s: &mut App, _, on| {
                    s.scope.workbench.keyboard.global_hotkey_enabled = on;
                })
                .build(cx),
        ),
        setting(
            "settings-row-keyboard-chord",
            cx,
            size,
            "Global shortcut chord",
            "System-wide key combination used when the global hotkey is enabled.",
            hotkey_select,
        ),
        stacked(
            "settings-row-keyboard-reference",
            cx,
            "Workspace shortcuts",
            "Active keyboard chords wired into the Weft shell across panes, command palette, and intercept.",
            shortcut_table,
        ),
        footer(
            cx,
            status_text(cx, "settings-keyboard-status", status),
            vec![
                ui::button(cx, "settings-keyboard-reset", "Reset defaults", Kind::Ghost)
                    .on_press(|s: &mut App, _| {
                        s.scope.workbench.keyboard = KeyboardPrefs::default();
                        save_keyboard(s);
                    })
                    .build(cx),
                ui::button(cx, "settings-keyboard-save", "Save", Kind::Primary)
                    .disabled(!dirty)
                    .loading(wb.keyboard_saving)
                    .on_press(|s: &mut App, _| save_keyboard(s))
                    .build(cx),
            ],
        ),
    ];
    list("settings-keyboard", cx, rows)
}

// ---- 05 · Programs ------------------------------------------------------------------------

pub(super) fn programs_page(app: &App, cx: &Cx, size: Size) -> El<App> {
    let wb = &app.scope.workbench;
    let p = &wb.programs;
    let dirty = wb.programs_dirty();
    let status = if dirty {
        "Unsaved changes".to_string()
    } else {
        format!(
            "{} tab width, {}",
            p.tab_width,
            if p.wrap_code { "wrap on" } else { "wrap off" }
        )
    };

    let rows = vec![
        setting(
            "settings-row-prog-chat",
            cx,
            size,
            "Chat layout",
            "Presentation style for AI Agent and native TSP conversation surfaces.",
            pref_segmented(
                app,
                cx,
                "settings-prog-chat",
                "Chat layout",
                &ChatLayout::ALL,
                p.chat_layout,
                |wb, v| wb.programs.chat_layout = v,
            ),
        ),
        setting(
            "settings-row-prog-thinking",
            cx,
            size,
            "Fold thinking blocks",
            "Collapse model reasoning traces by default so tool calls and answers stay scannable.",
            Switch::new("settings-prog-thinking", "Fold thinking blocks")
                .hide_label()
                .on(p.fold_thinking)
                .on_change(|s: &mut App, _, on| s.scope.workbench.programs.fold_thinking = on)
                .build(cx),
        ),
        setting(
            "settings-row-prog-diff",
            cx,
            size,
            "Diff layout",
            "Default view for response diffs, patch previews, and Comparer panels.",
            pref_segmented(
                app,
                cx,
                "settings-prog-diff",
                "Diff layout",
                &DiffLayout::ALL,
                p.diff_layout,
                |wb, v| wb.programs.diff_layout = v,
            ),
        ),
        setting(
            "settings-row-prog-wrap",
            cx,
            size,
            "Wrap code blocks",
            "Soft-wrap long lines in code editors, HTTP payloads, and script outputs.",
            Switch::new("settings-prog-wrap", "Wrap code blocks")
                .hide_label()
                .on(p.wrap_code)
                .on_change(|s: &mut App, _, on| s.scope.workbench.programs.wrap_code = on)
                .build(cx),
        ),
        setting(
            "settings-row-prog-tab",
            cx,
            size,
            "Tab width",
            "Number of spaces used when indenting scripts, JSON bodies, and Luau hooks.",
            pref_segmented(
                app,
                cx,
                "settings-prog-tab",
                "Tab width",
                &TAB_WIDTH_CHOICES,
                p.tab_width,
                |wb, v| wb.programs.tab_width = v,
            ),
        ),
        footer(
            cx,
            status_text(cx, "settings-prog-status", status),
            vec![
                ui::button(cx, "settings-prog-reset", "Reset defaults", Kind::Ghost)
                    .on_press(|s: &mut App, _| {
                        s.scope.workbench.programs = ProgramsPrefs::default();
                        save_programs(s);
                    })
                    .build(cx),
                ui::button(cx, "settings-prog-save", "Save", Kind::Primary)
                    .disabled(!dirty)
                    .loading(wb.programs_saving)
                    .on_press(|s: &mut App, _| save_programs(s))
                    .build(cx),
            ],
        ),
    ];
    list("settings-programs", cx, rows)
}

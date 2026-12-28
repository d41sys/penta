//! Layered keyboard shortcut engine: multi-key chord parsing, four-layer precedence
//! (built-in defaults -> preset -> plugin bindings -> user overrides/unbind), scope-aware
//! conflict detection, and persisted keyboard preferences.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The settings-file group holding the keyboard preferences.
pub const GROUP: &str = "keyboard";

/// Scope in which a keybinding is active.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum KeyScope {
    #[default]
    Global,
    Terminal,
    Editor,
    Proxy,
    Reverse,
    Agent,
    Find,
    Modal,
}

impl KeyScope {
    pub fn label(self) -> &'static str {
        match self {
            KeyScope::Global => "Global",
            KeyScope::Terminal => "Terminal",
            KeyScope::Editor => "Editor",
            KeyScope::Proxy => "Proxy",
            KeyScope::Reverse => "Reverse",
            KeyScope::Agent => "Agent",
            KeyScope::Find => "Find",
            KeyScope::Modal => "Modal",
        }
    }

    /// Two scopes overlap if they are equal or either is `Global`.
    pub fn overlaps(self, other: KeyScope) -> bool {
        self == other || self == KeyScope::Global || other == KeyScope::Global
    }
}

/// Logical grouping shown in Settings -> Keyboard.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum KeyTopic {
    #[default]
    WindowAndPalette,
    TabsAndSplits,
    Terminal,
    ProxyAndWeb,
    ReverseEngineering,
    Agent,
    ScrollbackAndFind,
}

impl KeyTopic {
    pub const ALL: [KeyTopic; 7] = [
        KeyTopic::WindowAndPalette,
        KeyTopic::TabsAndSplits,
        KeyTopic::Terminal,
        KeyTopic::ProxyAndWeb,
        KeyTopic::ReverseEngineering,
        KeyTopic::Agent,
        KeyTopic::ScrollbackAndFind,
    ];

    pub fn label(self) -> &'static str {
        match self {
            KeyTopic::WindowAndPalette => "Window and palette",
            KeyTopic::TabsAndSplits => "Tabs and splits",
            KeyTopic::Terminal => "Terminal",
            KeyTopic::ProxyAndWeb => "Proxy and web",
            KeyTopic::ReverseEngineering => "Reverse engineering",
            KeyTopic::Agent => "Agent",
            KeyTopic::ScrollbackAndFind => "Scrollback and find",
        }
    }
}

/// Overlay preset layered above built-in defaults and below user overrides.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeymapPreset {
    #[default]
    Default,
    MultiplexerPrefix,
    ViStyle,
    EmacsStyle,
}

impl KeymapPreset {
    pub const ALL: [KeymapPreset; 4] = [
        KeymapPreset::Default,
        KeymapPreset::MultiplexerPrefix,
        KeymapPreset::ViStyle,
        KeymapPreset::EmacsStyle,
    ];

    pub fn label(self) -> &'static str {
        match self {
            KeymapPreset::Default => "Default",
            KeymapPreset::MultiplexerPrefix => "Prefix",
            KeymapPreset::ViStyle => "Vi",
            KeymapPreset::EmacsStyle => "Emacs",
        }
    }
}

/// Which Option keys emit Meta/Alt escape sequences in terminal panes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionAsAlt {
    Off,
    Left,
    Right,
    Both,
    #[default]
    Auto,
}

impl OptionAsAlt {
    pub const ALL: [OptionAsAlt; 5] = [
        OptionAsAlt::Auto,
        OptionAsAlt::Off,
        OptionAsAlt::Left,
        OptionAsAlt::Right,
        OptionAsAlt::Both,
    ];

    pub fn label(self) -> &'static str {
        match self {
            OptionAsAlt::Auto => "Auto",
            OptionAsAlt::Off => "Off",
            OptionAsAlt::Left => "Left",
            OptionAsAlt::Right => "Right",
            OptionAsAlt::Both => "Both",
        }
    }
}

/// OS Secure Keyboard Entry policy for terminal password prompts and sensitive fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecureKeyboardMode {
    Off,
    #[default]
    AtPasswordPrompts,
    Always,
}

impl SecureKeyboardMode {
    pub const ALL: [SecureKeyboardMode; 3] = [
        SecureKeyboardMode::Off,
        SecureKeyboardMode::AtPasswordPrompts,
        SecureKeyboardMode::Always,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SecureKeyboardMode::Off => "Off",
            SecureKeyboardMode::AtPasswordPrompts => "Passwords",
            SecureKeyboardMode::Always => "Always",
        }
    }
}

/// Normalized modifier flags for a single key chord.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyMods {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub cmd: bool,
}

/// One parsed keystroke (e.g. `Cmd+Shift+P` or `Ctrl+B`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyChord {
    pub mods: KeyMods,
    pub key: String,
    pub modifier_tap: bool,
}

impl KeyChord {
    /// Parse a single chord like `cmd+shift+p`, `ctrl+b`, `alt+arrowleft`, or `ctrl` (when part of a tap sequence).
    pub fn parse(raw: &str, allow_modifier_only: bool) -> Result<KeyChord, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Chord cannot be empty.".to_string());
        }
        let mut mods = KeyMods::default();
        let mut key: Option<String> = None;
        let mut last_mod: Option<&'static str> = None;

        for part in trimmed.split('+') {
            let p = part.trim().to_lowercase();
            if p.is_empty() {
                return Err(format!("Empty key token in `{trimmed}`."));
            }
            match p.as_str() {
                "ctrl" | "control" => {
                    mods.ctrl = true;
                    last_mod = Some("Ctrl");
                }
                "alt" | "opt" | "option" | "meta" => {
                    mods.alt = true;
                    last_mod = Some("Alt");
                }
                "shift" => {
                    mods.shift = true;
                    last_mod = Some("Shift");
                }
                "cmd" | "super" | "mod" | "win" => {
                    mods.cmd = true;
                    last_mod = Some("Cmd");
                }
                other => {
                    if key.is_some() {
                        return Err(format!("Multiple non-modifier keys in `{trimmed}`."));
                    }
                    let normalized = normalize_key_token(other)?;
                    key = Some(normalized);
                }
            }
        }

        if let Some(k) = key {
            return Ok(KeyChord {
                mods,
                key: k,
                modifier_tap: false,
            });
        }
        if allow_modifier_only && let Some(m) = last_mod {
            return Ok(KeyChord {
                mods: KeyMods::default(),
                key: m.to_string(),
                modifier_tap: true,
            });
        }
        Err(format!(
            "Chord `{trimmed}` needs a key, not only modifiers."
        ))
    }

    /// Format canonically (`Ctrl+Alt+Shift+Cmd+Key`).
    pub fn format_canonical(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.mods.ctrl {
            parts.push("Ctrl");
        }
        if self.mods.alt {
            parts.push("Alt");
        }
        if self.mods.shift {
            parts.push("Shift");
        }
        if self.mods.cmd {
            parts.push("Cmd");
        }
        parts.push(&self.key);
        parts.join("+")
    }

    /// Format with compact keycap symbols (`⌃⌥⇧⌘Key`).
    pub fn format_symbols(&self) -> String {
        let mut out = String::new();
        if self.mods.ctrl {
            out.push('⌃');
        }
        if self.mods.alt {
            out.push('⌥');
        }
        if self.mods.shift {
            out.push('⇧');
        }
        if self.mods.cmd {
            out.push('⌘');
        }
        out.push_str(&self.key);
        out
    }

    /// Format as a Weft shortcut specification (`mod+shift+k`, `alt+shift+mod+arrowleft`),
    /// optionally swapping `Ctrl` and `Cmd`/`mod`. Returns `None` for modifier-only taps.
    pub fn to_weft_chord(&self, swap_ctrl_cmd: bool) -> Option<String> {
        if self.modifier_tap {
            return None;
        }
        let (ctrl, cmd) = if swap_ctrl_cmd {
            (self.mods.cmd, self.mods.ctrl)
        } else {
            (self.mods.ctrl, self.mods.cmd)
        };
        let mut parts: Vec<String> = Vec::new();
        if ctrl {
            parts.push("ctrl".to_string());
        }
        if self.mods.alt {
            parts.push("alt".to_string());
        }
        if self.mods.shift {
            parts.push("shift".to_string());
        }
        if cmd {
            parts.push("mod".to_string());
        }
        let key = match self.key.as_str() {
            "Left" => "arrowleft".to_string(),
            "Right" => "arrowright".to_string(),
            "Up" => "arrowup".to_string(),
            "Down" => "arrowdown".to_string(),
            "Esc" => "escape".to_string(),
            "Enter" => "enter".to_string(),
            "Space" => "space".to_string(),
            "Tab" => "tab".to_string(),
            "Backspace" => "backspace".to_string(),
            "Delete" => "delete".to_string(),
            other => other.to_ascii_lowercase(),
        };
        parts.push(key);
        Some(parts.join("+"))
    }
}

fn normalize_key_token(raw: &str) -> Result<String, String> {
    if raw.len() > 24 || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("Invalid key name `{raw}`."));
    }
    let mapped = match raw {
        "arrowleft" | "left" => "Left",
        "arrowright" | "right" => "Right",
        "arrowup" | "up" => "Up",
        "arrowdown" | "down" => "Down",
        "esc" | "escape" => "Esc",
        "enter" | "return" => "Enter",
        "space" | "spacebar" => "Space",
        "tab" => "Tab",
        "backspace" | "bs" => "Backspace",
        "delete" | "del" => "Delete",
        "," | "comma" => ",",
        "." | "period" => ".",
        "/" | "slash" => "/",
        "\\" | "backslash" => "\\",
        "[" => "[",
        "]" => "]",
        "-" | "minus" => "-",
        "=" | "equal" | "plus" => "=",
        "`" | "backquote" => "`",
        other if other.len() == 1 => return Ok(other.to_ascii_uppercase()),
        other
            if other.starts_with('f')
                && other[1..]
                    .parse::<u8>()
                    .is_ok_and(|n| (1..=24).contains(&n)) =>
        {
            return Ok(other.to_ascii_uppercase());
        }
        other => other,
    };
    Ok(mapped.to_string())
}

/// Sequence of 1 to 3 key chords separated by spaces (e.g. `Ctrl+B %` or `Ctrl Ctrl`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeySequence(pub Vec<KeyChord>);

impl KeySequence {
    pub fn parse(raw: &str) -> Result<KeySequence, String> {
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        if tokens.is_empty() {
            return Err("Shortcut cannot be empty.".to_string());
        }
        if tokens.len() > 3 {
            return Err("Shortcut sequences support at most 3 chords.".to_string());
        }
        let allow_mod_only = tokens.len() == 2 && tokens[0].eq_ignore_ascii_case(tokens[1]);
        let mut chords = Vec::with_capacity(tokens.len());
        for tok in tokens {
            chords.push(KeyChord::parse(tok, allow_mod_only)?);
        }
        Ok(KeySequence(chords))
    }

    pub fn format_canonical(&self) -> String {
        self.0
            .iter()
            .map(KeyChord::format_canonical)
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn format_symbols(&self) -> String {
        self.0
            .iter()
            .map(KeyChord::format_symbols)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Convert a single-chord sequence to Weft's shortcut parser syntax.
    pub fn to_weft_chord(&self, swap_ctrl_cmd: bool) -> Option<String> {
        if self.0.len() != 1 {
            return None;
        }
        self.0[0].to_weft_chord(swap_ctrl_cmd)
    }
}

/// User override entry for a command ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeybindOverride {
    Bind(String),
    Unbind,
}

/// Persisted keyboard preferences kept in the settings file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyboardPrefs {
    pub preset: KeymapPreset,
    pub prefix_chord: String,
    pub option_as_alt: OptionAsAlt,
    pub swap_ctrl_cmd: bool,
    pub secure_keyboard_entry: SecureKeyboardMode,
    pub show_secure_lock_indicator: bool,
    pub ime_in_terminals: bool,
    pub ime_in_editors: bool,
    pub global_toggle_hotkey: String,
    pub quick_terminal_hotkey: String,
    pub quick_terminal_hide_on_blur: bool,
    pub overrides: BTreeMap<String, KeybindOverride>,
}

impl Default for KeyboardPrefs {
    fn default() -> KeyboardPrefs {
        KeyboardPrefs {
            preset: KeymapPreset::Default,
            prefix_chord: "Ctrl+B".to_string(),
            option_as_alt: OptionAsAlt::Auto,
            swap_ctrl_cmd: false,
            secure_keyboard_entry: SecureKeyboardMode::AtPasswordPrompts,
            show_secure_lock_indicator: true,
            ime_in_terminals: true,
            ime_in_editors: true,
            global_toggle_hotkey: String::new(),
            quick_terminal_hotkey: String::new(),
            quick_terminal_hide_on_blur: true,
            overrides: BTreeMap::new(),
        }
    }
}

impl KeyboardPrefs {
    /// Validate prefix and global hotkeys before persisting.
    pub fn validate(&self) -> Result<(), String> {
        if !self.prefix_chord.trim().is_empty() {
            KeyChord::parse(&self.prefix_chord, false).map_err(|e| format!("Prefix key: {e}"))?;
        }
        let g = self.global_toggle_hotkey.trim();
        let q = self.quick_terminal_hotkey.trim();
        let g_parsed = if g.is_empty() {
            None
        } else {
            Some(KeyChord::parse(g, false).map_err(|e| format!("Global hotkey: {e}"))?)
        };
        let q_parsed = if q.is_empty() {
            None
        } else {
            Some(KeyChord::parse(q, false).map_err(|e| format!("Quick terminal hotkey: {e}"))?)
        };
        if let (Some(a), Some(b)) = (g_parsed, q_parsed)
            && a == b
        {
            return Err(
                "Global show/hide and quick terminal hotkeys must be different.".to_string(),
            );
        }
        for (cmd, ov) in &self.overrides {
            if let KeybindOverride::Bind(raw) = ov {
                KeySequence::parse(raw).map_err(|e| format!("Command `{cmd}`: {e}"))?;
            }
        }
        Ok(())
    }
}

/// Static definition of a bindable command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub topic: KeyTopic,
    pub scope: KeyScope,
    pub default_chord: &'static str,
}

/// Which layer supplied a resolved binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingSource {
    Default,
    Preset,
    Plugin,
    User,
    Unbound,
}

/// Effective binding for a single command after resolving all 4 layers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedBinding {
    pub id: String,
    pub label: String,
    pub topic: KeyTopic,
    pub scope: KeyScope,
    pub default_chord: String,
    pub sequence: Option<KeySequence>,
    pub source: BindingSource,
}

/// Two active commands sharing an identical sequence in overlapping scopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeymapConflict {
    pub sequence: String,
    pub first_id: String,
    pub second_id: String,
    pub scope_a: KeyScope,
    pub scope_b: KeyScope,
}

/// Built-in command catalog matching the shell's registered bindings.
pub fn default_commands() -> Vec<CommandSpec> {
    vec![
        CommandSpec {
            id: "shell-palette",
            label: "Command palette",
            topic: KeyTopic::WindowAndPalette,
            scope: KeyScope::Global,
            default_chord: "Cmd+K",
        },
        CommandSpec {
            id: "shell-palette-slash",
            label: "Command palette (outside text)",
            topic: KeyTopic::WindowAndPalette,
            scope: KeyScope::Global,
            default_chord: "/",
        },
        CommandSpec {
            id: "shell-settings",
            label: "Settings",
            topic: KeyTopic::WindowAndPalette,
            scope: KeyScope::Global,
            default_chord: "Cmd+,",
        },
        CommandSpec {
            id: "shell-workspaces",
            label: "Switch workspace",
            topic: KeyTopic::WindowAndPalette,
            scope: KeyScope::Global,
            default_chord: "Cmd+Shift+O",
        },
        CommandSpec {
            id: "shell-files-toggle",
            label: "Show or hide files",
            topic: KeyTopic::WindowAndPalette,
            scope: KeyScope::Global,
            default_chord: "Cmd+B",
        },
        CommandSpec {
            id: "shell-files-filter",
            label: "Filter files",
            topic: KeyTopic::WindowAndPalette,
            scope: KeyScope::Global,
            default_chord: "Cmd+Shift+E",
        },
        CommandSpec {
            id: "shell-quit",
            label: "Quit Penta",
            topic: KeyTopic::WindowAndPalette,
            scope: KeyScope::Global,
            default_chord: "Cmd+Q",
        },
        CommandSpec {
            id: "shell-close-pane",
            label: "Close pane",
            topic: KeyTopic::TabsAndSplits,
            scope: KeyScope::Global,
            default_chord: "Cmd+W",
        },
        CommandSpec {
            id: "shell-move-left",
            label: "Move pane left",
            topic: KeyTopic::TabsAndSplits,
            scope: KeyScope::Global,
            default_chord: "Alt+Shift+Cmd+Left",
        },
        CommandSpec {
            id: "shell-move-right",
            label: "Move pane right",
            topic: KeyTopic::TabsAndSplits,
            scope: KeyScope::Global,
            default_chord: "Alt+Shift+Cmd+Right",
        },
        CommandSpec {
            id: "shell-move-up",
            label: "Move pane up",
            topic: KeyTopic::TabsAndSplits,
            scope: KeyScope::Global,
            default_chord: "Alt+Shift+Cmd+Up",
        },
        CommandSpec {
            id: "shell-move-down",
            label: "Move pane down",
            topic: KeyTopic::TabsAndSplits,
            scope: KeyScope::Global,
            default_chord: "Alt+Shift+Cmd+Down",
        },
        CommandSpec {
            id: "shell-balance-splits",
            label: "Balance splits",
            topic: KeyTopic::TabsAndSplits,
            scope: KeyScope::Global,
            default_chord: "Cmd+Shift+B",
        },
        CommandSpec {
            id: "shell-pane-terminal",
            label: "Terminal",
            topic: KeyTopic::Terminal,
            scope: KeyScope::Global,
            default_chord: "Cmd+T",
        },
        CommandSpec {
            id: "shell-pane-history",
            label: "HTTP History",
            topic: KeyTopic::ProxyAndWeb,
            scope: KeyScope::Global,
            default_chord: "Cmd+1",
        },
        CommandSpec {
            id: "shell-pane-intercept",
            label: "Intercept",
            topic: KeyTopic::ProxyAndWeb,
            scope: KeyScope::Global,
            default_chord: "Cmd+2",
        },
        CommandSpec {
            id: "shell-pane-repeater",
            label: "Repeater",
            topic: KeyTopic::ProxyAndWeb,
            scope: KeyScope::Global,
            default_chord: "Cmd+3",
        },
        CommandSpec {
            id: "intercept-forward",
            label: "Forward held request",
            topic: KeyTopic::ProxyAndWeb,
            scope: KeyScope::Proxy,
            default_chord: "Cmd+Shift+F",
        },
        CommandSpec {
            id: "intercept-drop",
            label: "Drop held request",
            topic: KeyTopic::ProxyAndWeb,
            scope: KeyScope::Proxy,
            default_chord: "Cmd+Shift+X",
        },
        CommandSpec {
            id: "shell-pane-findings",
            label: "Findings",
            topic: KeyTopic::ReverseEngineering,
            scope: KeyScope::Global,
            default_chord: "Cmd+4",
        },
        CommandSpec {
            id: "shell-pane-graph",
            label: "Attack graph",
            topic: KeyTopic::ReverseEngineering,
            scope: KeyScope::Global,
            default_chord: "Cmd+5",
        },
        CommandSpec {
            id: "shell-pane-tools",
            label: "Tools",
            topic: KeyTopic::ReverseEngineering,
            scope: KeyScope::Global,
            default_chord: "Cmd+7",
        },
        CommandSpec {
            id: "shell-pane-agent",
            label: "Agent",
            topic: KeyTopic::Agent,
            scope: KeyScope::Global,
            default_chord: "Cmd+6",
        },
        CommandSpec {
            id: "shell-pane-notes",
            label: "Notes",
            topic: KeyTopic::Agent,
            scope: KeyScope::Global,
            default_chord: "Cmd+8",
        },
        CommandSpec {
            id: "shell-find",
            label: "Find and replace",
            topic: KeyTopic::ScrollbackAndFind,
            scope: KeyScope::Global,
            default_chord: "Cmd+F",
        },
    ]
}

fn preset_overrides(preset: KeymapPreset, prefix: &str) -> BTreeMap<&'static str, String> {
    let mut map = BTreeMap::new();
    let pfx = if prefix.trim().is_empty() {
        "Ctrl+B"
    } else {
        prefix.trim()
    };
    match preset {
        KeymapPreset::Default => {}
        KeymapPreset::MultiplexerPrefix => {
            map.insert("shell-pane-terminal", format!("{pfx} C"));
            map.insert("shell-close-pane", format!("{pfx} X"));
            map.insert("shell-balance-splits", format!("{pfx} ="));
            map.insert("shell-move-left", format!("{pfx} H"));
            map.insert("shell-move-right", format!("{pfx} L"));
            map.insert("shell-move-up", format!("{pfx} K"));
            map.insert("shell-move-down", format!("{pfx} J"));
        }
        KeymapPreset::ViStyle => {
            map.insert("shell-move-left", "Ctrl+Shift+H".to_string());
            map.insert("shell-move-right", "Ctrl+Shift+L".to_string());
            map.insert("shell-move-up", "Ctrl+Shift+K".to_string());
            map.insert("shell-move-down", "Ctrl+Shift+J".to_string());
        }
        KeymapPreset::EmacsStyle => {
            map.insert("shell-find", "Ctrl+S".to_string());
            map.insert("shell-close-pane", "Ctrl+X 0".to_string());
            map.insert("shell-palette", "Alt+X".to_string());
        }
    }
    map
}

/// Complete resolved keymap with conflict diagnostics.
#[derive(Clone, Debug, Default)]
pub struct ResolvedKeymap {
    pub bindings: Vec<ResolvedBinding>,
    pub conflicts: Vec<KeymapConflict>,
}

impl ResolvedKeymap {
    /// Resolve all 4 layers: built-in defaults -> preset -> plugin additive bindings -> user overrides.
    pub fn resolve(
        prefs: &KeyboardPrefs,
        plugin_bindings: &BTreeMap<String, String>,
    ) -> ResolvedKeymap {
        let preset_map = preset_overrides(prefs.preset, &prefs.prefix_chord);
        let mut bindings = Vec::new();
        let mut occupied: Vec<(KeySequence, KeyScope)> = Vec::new();

        for cmd in default_commands() {
            let default_seq = KeySequence::parse(cmd.default_chord).ok();
            let mut seq = default_seq.clone();
            let mut source = BindingSource::Default;

            if let Some(p_raw) = preset_map.get(cmd.id)
                && let Ok(parsed) = KeySequence::parse(p_raw)
            {
                seq = Some(parsed);
                source = BindingSource::Preset;
            }

            // Layer 3: plugin bindings are additive — only apply if not conflicting with defaults/preset.
            if let Some(plug_raw) = plugin_bindings.get(cmd.id)
                && let Ok(parsed) = KeySequence::parse(plug_raw)
                && !occupied
                    .iter()
                    .any(|(s, sc)| *s == parsed && sc.overlaps(cmd.scope))
            {
                seq = Some(parsed);
                source = BindingSource::Plugin;
            }

            // Layer 4: user overrides always win.
            if let Some(ov) = prefs.overrides.get(cmd.id) {
                match ov {
                    KeybindOverride::Unbind => {
                        seq = None;
                        source = BindingSource::Unbound;
                    }
                    KeybindOverride::Bind(raw) => {
                        if let Ok(parsed) = KeySequence::parse(raw) {
                            seq = Some(parsed);
                            source = BindingSource::User;
                        }
                    }
                }
            }

            if let Some(ref s) = seq {
                occupied.push((s.clone(), cmd.scope));
            }
            bindings.push(ResolvedBinding {
                id: cmd.id.to_string(),
                label: cmd.label.to_string(),
                topic: cmd.topic,
                scope: cmd.scope,
                default_chord: default_seq
                    .as_ref()
                    .map(KeySequence::format_canonical)
                    .unwrap_or_else(|| cmd.default_chord.to_string()),
                sequence: seq,
                source,
            });
        }

        let conflicts = detect_conflicts(&bindings);
        ResolvedKeymap {
            bindings,
            conflicts,
        }
    }

    pub fn chord_for(&self, id: &str) -> Option<String> {
        self.bindings
            .iter()
            .find(|b| b.id == id)
            .and_then(|b| b.sequence.as_ref().map(KeySequence::format_canonical))
    }

    pub fn has_conflict(&self, id: &str) -> bool {
        self.conflicts
            .iter()
            .any(|c| c.first_id == id || c.second_id == id)
    }
}

fn detect_conflicts(bindings: &[ResolvedBinding]) -> Vec<KeymapConflict> {
    let mut conflicts = Vec::new();
    for (i, a) in bindings.iter().enumerate() {
        let Some(ref seq_a) = a.sequence else {
            continue;
        };
        for b in &bindings[i + 1..] {
            let Some(ref seq_b) = b.sequence else {
                continue;
            };
            if seq_a == seq_b && a.scope.overlaps(b.scope) {
                conflicts.push(KeymapConflict {
                    sequence: seq_a.format_canonical(),
                    first_id: a.id.clone(),
                    second_id: b.id.clone(),
                    scope_a: a.scope,
                    scope_b: b.scope,
                });
            }
        }
    }
    conflicts
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_chords_and_sequences_canonically() {
        let c = KeySequence::parse("shift+mod+p").unwrap();
        assert_eq!(c.format_canonical(), "Shift+Cmd+P");

        let seq = KeySequence::parse("ctrl+b c").unwrap();
        assert_eq!(seq.format_canonical(), "Ctrl+B C");

        let dbl = KeySequence::parse("ctrl ctrl").unwrap();
        assert_eq!(dbl.format_canonical(), "Ctrl Ctrl");

        assert!(KeySequence::parse("ctrl+shift").is_err());
        assert!(KeySequence::parse("").is_err());
        assert!(KeySequence::parse("a b c d").is_err());
    }

    #[test]
    fn four_layer_precedence_and_unbind() {
        let mut prefs = KeyboardPrefs {
            preset: KeymapPreset::MultiplexerPrefix,
            prefix_chord: "Ctrl+A".to_string(),
            ..KeyboardPrefs::default()
        };
        prefs
            .overrides
            .insert("shell-close-pane".to_string(), KeybindOverride::Unbind);
        prefs.overrides.insert(
            "shell-settings".to_string(),
            KeybindOverride::Bind("cmd+shift+,".to_string()),
        );

        let plugins = BTreeMap::new();
        let resolved = ResolvedKeymap::resolve(&prefs, &plugins);

        assert_eq!(
            resolved.chord_for("shell-pane-terminal").as_deref(),
            Some("Ctrl+A C")
        );
        assert_eq!(resolved.chord_for("shell-close-pane"), None);
        assert_eq!(
            resolved.chord_for("shell-settings").as_deref(),
            Some("Shift+Cmd+,")
        );
    }

    #[test]
    fn detects_conflicts_in_overlapping_scopes() {
        let mut prefs = KeyboardPrefs::default();
        prefs.overrides.insert(
            "shell-settings".to_string(),
            KeybindOverride::Bind("Cmd+K".to_string()),
        );
        let resolved = ResolvedKeymap::resolve(&prefs, &BTreeMap::new());
        assert!(!resolved.conflicts.is_empty());
        assert!(resolved.has_conflict("shell-settings"));
        assert!(resolved.has_conflict("shell-palette"));
    }

    #[test]
    fn validates_duplicate_global_hotkeys() {
        let prefs = KeyboardPrefs {
            global_toggle_hotkey: "Alt+Space".to_string(),
            quick_terminal_hotkey: "alt+space".to_string(),
            ..KeyboardPrefs::default()
        };
        assert!(prefs.validate().is_err());
    }
}

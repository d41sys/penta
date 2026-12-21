//! Shared terminal security, paste-guard, output-folding, and native prompt segment settings.

use serde::{Deserialize, Serialize};

/// The settings-file group holding the terminal security & UX preferences.
pub const SECURITY_GROUP: &str = "terminal_security";

/// The settings-file group holding what a new terminal starts with.
pub const GROUP: &str = "terminal";

/// Rows of scrollback a terminal keeps unless set otherwise.
pub const SCROLLBACK_ROWS: usize = 2_000;
/// The fewest and most rows of scrollback a terminal can be set to keep.
pub const SCROLLBACK_RANGE: (usize, usize) = (200, 50_000);

/// What a new terminal starts with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TerminalPrefs {
    /// The command line a new shell runs; empty runs the login shell.
    pub shell: String,
    /// Rows of scrollback a new terminal keeps.
    pub scrollback: usize,
    /// Penta draws the prompt's context (directory, branch, last status) above the prompt.
    pub native_prompt: bool,
    /// Selecting text in a terminal copies it.
    pub copy_on_select: bool,
}

impl Default for TerminalPrefs {
    fn default() -> TerminalPrefs {
        TerminalPrefs {
            shell: String::new(),
            scrollback: SCROLLBACK_ROWS,
            native_prompt: true,
            copy_on_select: false,
        }
    }
}

impl TerminalPrefs {
    /// The prefs with the scrollback within what a terminal can keep.
    pub fn normalized(mut self) -> TerminalPrefs {
        self.scrollback = self
            .scrollback
            .clamp(SCROLLBACK_RANGE.0, SCROLLBACK_RANGE.1);
        self
    }
}

/// Maximum configurable auto-fold line threshold (`0` disables auto-folding).
pub const FOLD_OUTPUT_LINES_RANGE: (u32, u32) = (0, 500);
/// Large paste confirmation threshold bounds in bytes (`1 KiB..=1 MiB`).
pub const LARGE_PASTE_BYTES_RANGE: (usize, usize) = (1024, 1024 * 1024);

/// Policy governing OSC 52 terminal clipboard write escape sequences.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardWritePolicy {
    #[default]
    Ask,
    Allow,
    Deny,
}

impl ClipboardWritePolicy {
    pub const ALL: [ClipboardWritePolicy; 3] = [
        ClipboardWritePolicy::Ask,
        ClipboardWritePolicy::Allow,
        ClipboardWritePolicy::Deny,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ClipboardWritePolicy::Ask => "Ask",
            ClipboardWritePolicy::Allow => "Allow",
            ClipboardWritePolicy::Deny => "Deny",
        }
    }
}

/// Policy governing OSC 8 terminal hyperlinks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HyperlinkPolicy {
    #[default]
    AskExternal,
    Allow,
    Deny,
}

impl HyperlinkPolicy {
    pub const ALL: [HyperlinkPolicy; 3] = [
        HyperlinkPolicy::AskExternal,
        HyperlinkPolicy::Allow,
        HyperlinkPolicy::Deny,
    ];

    pub fn label(self) -> &'static str {
        match self {
            HyperlinkPolicy::AskExternal => "Confirm",
            HyperlinkPolicy::Allow => "Allow",
            HyperlinkPolicy::Deny => "Block",
        }
    }
}

/// Paste safety guard configuration for terminal panes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasteGuardPrefs {
    pub confirm_risky_paste: bool,
    pub confirm_large_paste_bytes: usize,
    pub replace_dangerous_control_codes: bool,
    pub replace_newline: bool,
    pub quote_urls_at_prompt: bool,
}

impl Default for PasteGuardPrefs {
    fn default() -> Self {
        Self {
            confirm_risky_paste: true,
            confirm_large_paste_bytes: 16 * 1024,
            replace_dangerous_control_codes: true,
            replace_newline: false,
            quote_urls_at_prompt: true,
        }
    }
}

/// Terminal OSC notification preferences (OSC 9, OSC 99, OSC 777).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TerminalNotificationPrefs {
    pub enabled: bool,
    pub osc9: bool,
    pub osc99: bool,
    pub osc777: bool,
    pub background_only: bool,
}

impl Default for TerminalNotificationPrefs {
    fn default() -> Self {
        Self {
            enabled: true,
            osc9: true,
            osc99: true,
            osc777: true,
            background_only: true,
        }
    }
}

/// Individual segment visibility for Penta's native rendered terminal prompt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NativePromptSegments {
    pub show_cwd: bool,
    pub show_git: bool,
    pub show_exit_code: bool,
    pub show_duration: bool,
    pub show_scope_badge: bool,
}

impl Default for NativePromptSegments {
    fn default() -> Self {
        Self {
            show_cwd: true,
            show_git: true,
            show_exit_code: true,
            show_duration: true,
            show_scope_badge: true,
        }
    }
}

/// Complete terminal security, folding, and prompt preferences kept in the settings file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TerminalSecurityPrefs {
    pub clipboard_write: ClipboardWritePolicy,
    pub hyperlinks: HyperlinkPolicy,
    pub paste: PasteGuardPrefs,
    pub notifications: TerminalNotificationPrefs,
    pub fold_output_lines: u32,
    pub command_lenses_enabled: bool,
    pub disabled_lenses: Vec<String>,
    pub prompt_segments: NativePromptSegments,
}

impl Default for TerminalSecurityPrefs {
    fn default() -> Self {
        Self {
            clipboard_write: ClipboardWritePolicy::Ask,
            hyperlinks: HyperlinkPolicy::AskExternal,
            paste: PasteGuardPrefs::default(),
            notifications: TerminalNotificationPrefs::default(),
            fold_output_lines: 6,
            command_lenses_enabled: true,
            disabled_lenses: Vec::new(),
            prompt_segments: NativePromptSegments::default(),
        }
    }
}

impl TerminalSecurityPrefs {
    pub fn normalized(mut self) -> Self {
        self.fold_output_lines = self
            .fold_output_lines
            .clamp(FOLD_OUTPUT_LINES_RANGE.0, FOLD_OUTPUT_LINES_RANGE.1);
        self.paste.confirm_large_paste_bytes = self
            .paste
            .confirm_large_paste_bytes
            .clamp(LARGE_PASTE_BYTES_RANGE.0, LARGE_PASTE_BYTES_RANGE.1);
        self.disabled_lenses.sort();
        self.disabled_lenses.dedup();
        self
    }

    pub fn is_lens_enabled(&self, lens_id: &str) -> bool {
        self.command_lenses_enabled && !self.disabled_lenses.iter().any(|id| id == lens_id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn terminal_prefs_keep_defaults_for_what_is_not_written_and_clamp_the_scrollback() {
        let old: TerminalPrefs = serde_json::from_str(r#"{"shell":"/bin/sh -l"}"#).unwrap();
        assert_eq!(old.scrollback, SCROLLBACK_ROWS);
        assert!(old.native_prompt && !old.copy_on_select);
        for (raw, want) in [
            (r#"{"scrollback":18446744073709551615}"#, SCROLLBACK_RANGE.1),
            (r#"{"scrollback":0}"#, SCROLLBACK_RANGE.0),
            (r#"{"scrollback":300}"#, 300),
        ] {
            let prefs: TerminalPrefs = serde_json::from_str(raw).unwrap();
            assert_eq!(prefs.normalized().scrollback, want, "{raw}");
        }
    }

    #[test]
    fn a_file_with_one_bad_value_keeps_the_rest_and_clamps_the_numbers() {
        use crate::file::SettingsFile;
        let read = |text: &str| {
            SettingsFile::parse(text)
                .unwrap()
                .group::<TerminalPrefs>(GROUP)
        };
        let (prefs, problems) = read(&format!(
            r#"{{ "{GROUP}": {{ "shell": 3, "scrollback": 9, "copy_on_select": true }} }}"#
        ));
        assert_eq!(problems.len(), 1);
        assert_eq!(prefs.shell, "");
        assert!(prefs.copy_on_select);
        assert_eq!(prefs.normalized().scrollback, SCROLLBACK_RANGE.0);
        let (prefs, problems) = read(&format!(r#"{{ "{GROUP}": {{ "scrollback": -5 }} }}"#));
        assert_eq!(problems.len(), 1);
        assert_eq!(prefs.scrollback, SCROLLBACK_ROWS);
    }

    #[test]
    fn terminal_security_prefs_clamps_bounds_and_dedups_lenses() {
        let p = TerminalSecurityPrefs {
            fold_output_lines: 9999,
            paste: PasteGuardPrefs {
                confirm_large_paste_bytes: 10,
                ..PasteGuardPrefs::default()
            },
            disabled_lenses: vec!["nmap".into(), "curl".into(), "nmap".into()],
            ..TerminalSecurityPrefs::default()
        }
        .normalized();
        assert_eq!(p.fold_output_lines, FOLD_OUTPUT_LINES_RANGE.1);
        assert_eq!(p.paste.confirm_large_paste_bytes, LARGE_PASTE_BYTES_RANGE.0);
        assert_eq!(p.disabled_lenses, vec!["curl", "nmap"]);
        assert!(!p.is_lens_enabled("nmap"));
        assert!(p.is_lens_enabled("httpx"));
    }
}

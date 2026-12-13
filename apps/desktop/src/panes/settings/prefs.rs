//! Workspace KV-backed preference models and validation helpers for Settings.

use penta_core::{AlertChannelConfig, AlertChannelKind, WorkspaceStore};
use penta_policy::{AssessmentIdentity, NoiseProfile};
use serde::{Deserialize, Serialize};

use crate::host::now_ms;

pub(super) const GENERAL_PREFS_KV: &str = "weft_general_prefs";
pub(super) const TERMINAL_PREFS_KV: &str = "weft_terminal_prefs";
pub(super) const KEYBOARD_PREFS_KV: &str = "weft_keyboard_prefs";
pub(super) const PROGRAMS_PREFS_KV: &str = "weft_programs_prefs";
pub(super) const ALERT_CHANNELS_KV: &str = "alert_channels_json";
pub(super) const ASSESSMENT_IDENTITY_KV: &str = "assessment_identity_json";
pub(super) const NOISE_PROFILE_KV: &str = "noise_profile";

// ---- General ------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum LinkClickBehavior {
    #[default]
    OpenBrowser,
    AskFirst,
    CopyUrl,
}

impl LinkClickBehavior {
    pub(super) const ALL: [(Self, &'static str); 3] = [
        (Self::OpenBrowser, "Open in browser"),
        (Self::AskFirst, "Ask first"),
        (Self::CopyUrl, "Copy URL"),
    ];
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct GeneralPrefs {
    pub shell: String,
    pub start_folder: String,
    pub confirm_on_close: bool,
    pub copy_on_select: bool,
    pub link_click: LinkClickBehavior,
}

impl Default for GeneralPrefs {
    fn default() -> Self {
        Self {
            shell: String::new(),
            start_folder: String::new(),
            confirm_on_close: true,
            copy_on_select: false,
            link_click: LinkClickBehavior::OpenBrowser,
        }
    }
}

/// Validate a shell command line via `penta_pty::resolve_shell_setting`.
/// Returns `Ok(None)` for an empty line (use login shell) or `Ok(Some(resolved_program_path))`.
pub(super) fn validate_shell_setting(line: &str) -> Result<Option<String>, String> {
    match penta_pty::resolve_shell_setting(line) {
        Ok(Some(launch)) => Ok(Some(launch.program.display().to_string())),
        Ok(None) => Ok(None),
        Err(err) => Err(err.to_string()),
    }
}

// ---- Terminal -----------------------------------------------------------------------------

pub(super) const TERMINAL_FONT_DEFAULT: u16 = 13;
pub(super) const TERMINAL_FONT_MIN: u16 = 10;
pub(super) const TERMINAL_FONT_MAX: u16 = 24;
pub(super) const SCROLLBACK_CHOICES: [(u32, &str); 4] = [
    (1_000, "1,000"),
    (5_000, "5,000"),
    (10_000, "10,000"),
    (50_000, "50,000"),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum CursorShape {
    #[default]
    Block,
    Bar,
    Underline,
}

impl CursorShape {
    pub(super) const ALL: [(Self, &'static str); 3] = [
        (Self::Block, "Block"),
        (Self::Bar, "Bar"),
        (Self::Underline, "Underline"),
    ];
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct TerminalPrefs {
    pub font_size: u16,
    pub scrollback_lines: u32,
    pub cursor_shape: CursorShape,
    pub visual_bell: bool,
    pub confirm_risky_paste: bool,
    pub sanitize_paste_controls: bool,
    pub native_prompt: bool,
    pub native_completions: bool,
}

impl Default for TerminalPrefs {
    fn default() -> Self {
        Self {
            font_size: TERMINAL_FONT_DEFAULT,
            scrollback_lines: 10_000,
            cursor_shape: CursorShape::Block,
            visual_bell: true,
            confirm_risky_paste: true,
            sanitize_paste_controls: true,
            native_prompt: true,
            native_completions: true,
        }
    }
}

// ---- Keyboard -----------------------------------------------------------------------------

pub(super) const GLOBAL_HOTKEY_PRESETS: [&str; 4] = ["⌘⇧P", "⌃⌥P", "⌘⌥Space", "None"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct KeyboardPrefs {
    pub global_hotkey_enabled: bool,
    pub global_hotkey: String,
}

impl Default for KeyboardPrefs {
    fn default() -> Self {
        Self {
            global_hotkey_enabled: false,
            global_hotkey: "⌘⇧P".to_string(),
        }
    }
}

// ---- Programs -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ChatLayout {
    #[default]
    Bubbles,
    Transcript,
    Compact,
}

impl ChatLayout {
    pub(super) const ALL: [(Self, &'static str); 3] = [
        (Self::Bubbles, "Bubbles"),
        (Self::Transcript, "Transcript"),
        (Self::Compact, "Compact"),
    ];
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DiffLayout {
    #[default]
    SideBySide,
    Unified,
}

impl DiffLayout {
    pub(super) const ALL: [(Self, &'static str); 2] = [
        (Self::SideBySide, "Side by side"),
        (Self::Unified, "Unified"),
    ];
}

pub(super) const TAB_WIDTH_CHOICES: [(u8, &str); 3] =
    [(2, "2 spaces"), (4, "4 spaces"), (8, "8 spaces")];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct ProgramsPrefs {
    pub chat_layout: ChatLayout,
    pub fold_thinking: bool,
    pub diff_layout: DiffLayout,
    pub wrap_code: bool,
    pub tab_width: u8,
}

impl Default for ProgramsPrefs {
    fn default() -> Self {
        Self {
            chat_layout: ChatLayout::Bubbles,
            fold_thinking: true,
            diff_layout: DiffLayout::SideBySide,
            wrap_code: false,
            tab_width: 4,
        }
    }
}

// ---- KV persistence helpers ---------------------------------------------------------------

pub(super) fn load_kv_json<T>(store: &WorkspaceStore, key: &str) -> Result<T, String>
where
    T: Default + serde::de::DeserializeOwned,
{
    match store.get_kv(key).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| format!("{key} is unreadable: {e}")),
        None => Ok(T::default()),
    }
}

pub(super) fn save_kv_json<T: Serialize>(
    store: &WorkspaceStore,
    key: &str,
    value: &T,
) -> Result<(), String> {
    let raw = serde_json::to_string(value).map_err(|e| e.to_string())?;
    store.set_kv(key, &raw, now_ms()).map_err(|e| e.to_string())
}

pub(super) fn load_alert_channels(
    store: &WorkspaceStore,
) -> Result<Vec<AlertChannelConfig>, String> {
    load_kv_json(store, ALERT_CHANNELS_KV)
}

pub(super) fn save_alert_channels(
    store: &WorkspaceStore,
    channels: &[AlertChannelConfig],
) -> Result<(), String> {
    save_kv_json(store, ALERT_CHANNELS_KV, &channels)
}

pub(super) fn load_assessment_identity(
    store: &WorkspaceStore,
) -> Result<AssessmentIdentity, String> {
    load_kv_json(store, ASSESSMENT_IDENTITY_KV)
}

pub(super) fn save_assessment_identity(
    store: &WorkspaceStore,
    identity: &AssessmentIdentity,
) -> Result<(), String> {
    save_kv_json(store, ASSESSMENT_IDENTITY_KV, identity)
}

pub(super) fn load_noise_profile(store: &WorkspaceStore) -> NoiseProfile {
    store
        .get_kv(NOISE_PROFILE_KV)
        .ok()
        .flatten()
        .map_or(NoiseProfile::Balanced, |raw| {
            NoiseProfile::from_str_lossy(&raw)
        })
}

pub(super) fn save_noise_profile(
    store: &WorkspaceStore,
    profile: NoiseProfile,
) -> Result<(), String> {
    store
        .set_kv(NOISE_PROFILE_KV, profile.as_str(), now_ms())
        .map_err(|e| e.to_string())
}

pub(super) const ALERT_KIND_CHOICES: [(AlertChannelKind, &str); 7] = [
    (AlertChannelKind::Slack, "Slack"),
    (AlertChannelKind::Discord, "Discord"),
    (AlertChannelKind::Telegram, "Telegram"),
    (AlertChannelKind::DingTalk, "DingTalk"),
    (AlertChannelKind::Feishu, "Feishu / Lark"),
    (AlertChannelKind::WeCom, "WeCom"),
    (AlertChannelKind::Webhook, "Webhook"),
];

pub(super) const ALERT_SEVERITY_CHOICES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

pub(super) fn alert_kind_label(kind: AlertChannelKind) -> &'static str {
    ALERT_KIND_CHOICES
        .iter()
        .find_map(|(k, label)| (*k == kind).then_some(*label))
        .unwrap_or("Webhook")
}

/// Split comma/whitespace separated origins for `AssessmentIdentity`.
pub(super) fn parse_origins(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let owned = item.to_string();
        if !out.contains(&owned) {
            out.push(owned);
        }
    }
    out
}

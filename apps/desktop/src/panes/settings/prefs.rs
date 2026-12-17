//! Workspace KV-backed preferences for Settings and their validation.

use penta_core::WorkspaceStore;
use penta_policy::{AssessmentIdentity, NoiseProfile};
use serde::{Deserialize, Serialize};

use crate::host::now_ms;

pub(super) const TERMINAL_PREFS_KV: &str = "weft_terminal_prefs";
pub(super) const NOISE_PROFILE_KV: &str = "noise_profile";
/// Where earlier builds kept the terminal's shell.
const GENERAL_PREFS_KV: &str = "weft_general_prefs";
/// Read by `host::unapplied_settings`: while enabled, this app refuses to start the proxy.
const ASSESSMENT_IDENTITY_KV: &str = "assessment_identity_json";

/// The fewest and most rows of scrollback a terminal can be set to keep.
pub(super) const SCROLLBACK_RANGE: (usize, usize) = (200, 50_000);

/// What a new terminal starts with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct TerminalPrefs {
    /// The command line a new shell runs; empty runs the login shell.
    pub shell: String,
    /// Rows of scrollback a new terminal keeps.
    pub scrollback: usize,
    /// Penta draws the prompt's context (directory, branch, last status) above the prompt.
    #[serde(default = "yes")]
    pub native_prompt: bool,
    /// Selecting text in a terminal copies it.
    pub copy_on_select: bool,
}

fn yes() -> bool {
    true
}

impl Default for TerminalPrefs {
    fn default() -> TerminalPrefs {
        TerminalPrefs {
            shell: String::new(),
            scrollback: crate::panes::terminal::SCROLLBACK_ROWS,
            native_prompt: true,
            copy_on_select: false,
        }
    }
}

impl TerminalPrefs {
    /// The scrollback, within what a terminal can keep.
    pub fn scrollback_rows(&self) -> usize {
        self.scrollback
            .clamp(SCROLLBACK_RANGE.0, SCROLLBACK_RANGE.1)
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

/// The terminal prefs. A save without a `shell` (earlier builds kept it in the General prefs)
/// takes the shell from there.
pub(super) fn load_terminal_prefs(store: &WorkspaceStore) -> Result<TerminalPrefs, String> {
    let raw: serde_json::Value = load_kv_json(store, TERMINAL_PREFS_KV)?;
    if raw.get("shell").is_some() {
        let mut prefs: TerminalPrefs = serde_json::from_value(raw)
            .map_err(|e| format!("{TERMINAL_PREFS_KV} is unreadable: {e}"))?;
        prefs.scrollback = prefs.scrollback_rows();
        return Ok(prefs);
    }
    let general: serde_json::Value = load_kv_json(store, GENERAL_PREFS_KV)?;
    Ok(TerminalPrefs {
        shell: general
            .get("shell")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        ..TerminalPrefs::default()
    })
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

/// Origins typed apart by commas or spaces, each once.
pub(super) fn parse_origins(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        if !out.iter().any(|o| o == item) {
            out.push(item.to_string());
        }
    }
    out
}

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

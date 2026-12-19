//! The engagement settings Settings keeps in the workspace, and their validation.

use domain::WorkspaceStore;
use policy::{AssessmentIdentity, NoiseProfile};
use serde::Serialize;

use crate::host::now_ms;

pub(super) const NOISE_PROFILE_KV: &str = "noise_profile";
/// Read by `host::unapplied_settings`: while enabled, this app refuses to start the proxy.
const ASSESSMENT_IDENTITY_KV: &str = "assessment_identity_json";

/// Validate a shell command line via `pty::resolve_shell_setting`.
/// Returns `Ok(None)` for an empty line (use login shell) or `Ok(Some(resolved_program_path))`.
pub(super) fn validate_shell_setting(line: &str) -> Result<Option<String>, String> {
    match pty::resolve_shell_setting(line) {
        Ok(Some(launch)) => Ok(Some(launch.program.display().to_string())),
        Ok(None) => Ok(None),
        Err(err) => Err(err.to_string()),
    }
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

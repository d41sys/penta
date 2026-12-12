//! Intercept settings: per-phase switches, the "in scope only" switch and ordered rules saved
//! with the workspace, quick exclusions, bulk forward/drop and the recent-decision history.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use penta_proxy::{
    InterceptController, InterceptDecision, InterceptPhase, InterceptRule, QuickExclusion,
    default_intercept_rules, validate_intercept_rules,
};
use serde::{Deserialize, Serialize};

use crate::DesktopState;

const RULES_FILE: &str = "intercept-rules.json";

const fn default_true() -> bool {
    true
}

/// What `intercept-rules.json` holds. A workspace without the file starts from [`Self::default`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SavedInterceptSettings {
    rules: Vec<InterceptRule>,
    #[serde(default = "default_true")]
    in_scope_only: bool,
}

impl Default for SavedInterceptSettings {
    fn default() -> Self {
        Self {
            rules: default_intercept_rules(),
            in_scope_only: true,
        }
    }
}

fn rules_path(workspace_dir: &Path) -> PathBuf {
    workspace_dir.join(RULES_FILE)
}

fn load_settings(workspace_dir: &Path) -> Result<SavedInterceptSettings, String> {
    match std::fs::read(rules_path(workspace_dir)) {
        Ok(bytes) => serde_json::from_slice::<SavedInterceptSettings>(&bytes)
            .map_err(|e| format!("{RULES_FILE} is unreadable: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SavedInterceptSettings::default()),
        Err(e) => Err(e.to_string()),
    }
}

fn save_settings(workspace_dir: &Path, settings: &SavedInterceptSettings) -> Result<(), String> {
    let path = rules_path(workspace_dir);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(settings).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

/// Load the workspace's saved settings into a freshly started proxy.
pub(crate) fn restore_intercept_rules(workspace_dir: &Path, intercept: &InterceptController) {
    let restored = load_settings(workspace_dir).and_then(|saved| {
        intercept.set_in_scope_only(saved.in_scope_only);
        intercept.set_rules(saved.rules).map_err(|e| e.to_string())
    });
    if let Err(err) = restored {
        eprintln!("penta: intercept rules not restored: {err}");
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct InterceptStatePayload {
    proxy_running: bool,
    /// The master switch; the phase settings below only hold messages while it is on.
    enabled: bool,
    requests_enabled: bool,
    responses_enabled: bool,
    in_scope_only: bool,
    rules: Vec<InterceptRule>,
    history: Vec<InterceptDecision>,
    /// Messages forwarded without holding because the queue was full, since the proxy started.
    queue_full_forwarded: u64,
}

#[tauri::command]
pub(crate) async fn get_intercept_state(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<InterceptStatePayload, String> {
    let guard = state.active_proxy.lock().await;
    Ok(match guard.as_ref() {
        Some(proxy) => InterceptStatePayload {
            proxy_running: true,
            enabled: proxy.intercept.is_enabled(),
            requests_enabled: proxy.intercept.phase_enabled(InterceptPhase::Request),
            responses_enabled: proxy.intercept.phase_enabled(InterceptPhase::Response),
            in_scope_only: proxy.intercept.in_scope_only(),
            rules: proxy.intercept.rules(),
            history: proxy.intercept.history(),
            queue_full_forwarded: proxy.intercept.queue_full_forwarded(),
        },
        None => {
            let saved = load_settings(&state.workspace_dir)?;
            InterceptStatePayload {
                proxy_running: false,
                enabled: false,
                requests_enabled: false,
                responses_enabled: false,
                in_scope_only: saved.in_scope_only,
                rules: saved.rules,
                history: Vec::new(),
                queue_full_forwarded: 0,
            }
        }
    })
}

#[tauri::command]
pub(crate) async fn set_intercept_phase_enabled(
    state: tauri::State<'_, Arc<DesktopState>>,
    phase: InterceptPhase,
    enabled: bool,
) -> Result<bool, String> {
    let guard = state.active_proxy.lock().await;
    let proxy = guard
        .as_ref()
        .ok_or_else(|| "Start the MITM proxy first before enabling intercept.".to_string())?;
    proxy.intercept.set_phase_enabled(phase, enabled);
    Ok(proxy.intercept.phase_enabled(phase))
}

/// Validate, save and apply the ordered rule list; held messages the new rules no longer pause
/// are forwarded. Rules are saved even while the proxy is off.
#[tauri::command]
pub(crate) async fn set_intercept_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
    rules: Vec<InterceptRule>,
) -> Result<Vec<InterceptRule>, String> {
    validate_intercept_rules(&rules).map_err(|e| e.to_string())?;
    let guard = state.active_proxy.lock().await;
    let saved = SavedInterceptSettings {
        rules: rules.clone(),
        ..load_settings(&state.workspace_dir)?
    };
    save_settings(&state.workspace_dir, &saved)?;
    if let Some(proxy) = guard.as_ref() {
        proxy
            .intercept
            .set_rules(rules.clone())
            .map_err(|e| e.to_string())?;
    }
    Ok(rules)
}

/// Save and apply the "in scope only" switch; switching it on forwards held out-of-scope messages.
#[tauri::command]
pub(crate) async fn set_intercept_in_scope_only(
    state: tauri::State<'_, Arc<DesktopState>>,
    enabled: bool,
) -> Result<bool, String> {
    let guard = state.active_proxy.lock().await;
    let saved = SavedInterceptSettings {
        in_scope_only: enabled,
        ..load_settings(&state.workspace_dir)?
    };
    save_settings(&state.workspace_dir, &saved)?;
    if let Some(proxy) = guard.as_ref() {
        proxy.intercept.set_in_scope_only(enabled);
    }
    Ok(enabled)
}

/// Exclude the held message's host or extension from now on and forward it.
#[tauri::command]
pub(crate) async fn add_intercept_quick_exclusion(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: u64,
    kind: QuickExclusion,
) -> Result<InterceptRule, String> {
    let guard = state.active_proxy.lock().await;
    let proxy = guard
        .as_ref()
        .ok_or_else(|| "proxy is not running".to_string())?;
    let rule = proxy
        .intercept
        .add_quick_exclusion(id, kind)
        .ok_or_else(|| match kind {
            QuickExclusion::Host => format!("Intercept #{id} is no longer pending."),
            QuickExclusion::Extension => {
                format!("Intercept #{id} is gone or its path has no file extension.")
            }
        })?;
    save_settings(
        &state.workspace_dir,
        &SavedInterceptSettings {
            rules: proxy.intercept.rules(),
            in_scope_only: proxy.intercept.in_scope_only(),
        },
    )?;
    Ok(rule)
}

/// Forward (or drop) every held message. Returns how many were resolved.
#[tauri::command]
pub(crate) async fn resolve_all_intercepts(
    state: tauri::State<'_, Arc<DesktopState>>,
    drop: bool,
) -> Result<usize, String> {
    let guard = state.active_proxy.lock().await;
    Ok(guard.as_ref().map_or(0, |proxy| {
        if drop {
            proxy.intercept.drop_all()
        } else {
            proxy.intercept.forward_all()
        }
    }))
}

#[tauri::command]
pub(crate) async fn clear_intercept_history(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<(), String> {
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.intercept.clear_history();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_proxy::{InterceptRuleAction, STATIC_FILES_RULE_ID};

    fn temp_dir(tag: &str) -> Result<PathBuf, String> {
        let dir =
            std::env::temp_dir().join(format!("penta-intercept-cmds-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn saved_settings_round_trip_in_order() -> Result<(), String> {
        let dir = temp_dir("round-trip")?;
        let rules: Vec<InterceptRule> = serde_json::from_value(serde_json::json!([
            { "id": "a", "action": "exclude", "extensions": ["png"] },
            { "id": "b", "action": "include", "path_regex": "^/api", "enabled": false },
        ]))
        .map_err(|e| e.to_string())?;
        let saved = SavedInterceptSettings {
            rules: rules.clone(),
            in_scope_only: false,
        };
        save_settings(&dir, &saved)?;
        let loaded = load_settings(&dir)?;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(loaded, saved);
        assert_eq!(loaded.rules[0].action, InterceptRuleAction::Exclude);
        assert!(loaded.rules[0].enabled);
        assert!(!loaded.rules[1].enabled);
        Ok(())
    }

    #[test]
    fn a_new_workspace_starts_with_the_static_files_rule_and_in_scope_only() -> Result<(), String> {
        let dir = temp_dir("defaults")?;
        let fresh = load_settings(&dir)?;
        assert!(fresh.in_scope_only);
        assert_eq!(fresh.rules.len(), 1);
        assert_eq!(fresh.rules[0].id, STATIC_FILES_RULE_ID);
        assert_eq!(fresh.rules[0].action, InterceptRuleAction::Exclude);
        assert!(fresh.rules[0].extensions.iter().any(|e| e == "woff2"));

        // A saved file from before the switch existed keeps its rules and turns the switch on.
        std::fs::write(rules_path(&dir), br#"{"rules":[]}"#).map_err(|e| e.to_string())?;
        let legacy = load_settings(&dir)?;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(legacy.rules.is_empty());
        assert!(legacy.in_scope_only);
        Ok(())
    }
}

//! Intercept settings: per-phase switches, ordered rules saved with the workspace, quick
//! exclusions, bulk forward/drop and the recent-decision history.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use penta_proxy::{
    InterceptController, InterceptDecision, InterceptPhase, InterceptRule, QuickExclusion,
    validate_intercept_rules,
};
use serde::{Deserialize, Serialize};

use crate::DesktopState;

const RULES_FILE: &str = "intercept-rules.json";

#[derive(Debug, Default, Serialize, Deserialize)]
struct SavedInterceptRules {
    rules: Vec<InterceptRule>,
}

fn rules_path(workspace_dir: &Path) -> PathBuf {
    workspace_dir.join(RULES_FILE)
}

fn load_rules(workspace_dir: &Path) -> Result<Vec<InterceptRule>, String> {
    match std::fs::read(rules_path(workspace_dir)) {
        Ok(bytes) => serde_json::from_slice::<SavedInterceptRules>(&bytes)
            .map(|saved| saved.rules)
            .map_err(|e| format!("{RULES_FILE} is unreadable: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.to_string()),
    }
}

fn save_rules(workspace_dir: &Path, rules: &[InterceptRule]) -> Result<(), String> {
    let path = rules_path(workspace_dir);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(&SavedInterceptRules {
        rules: rules.to_vec(),
    })
    .map_err(|e| e.to_string())?;
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

/// Load the workspace's saved rules into a freshly started proxy.
pub(crate) fn restore_intercept_rules(workspace_dir: &Path, intercept: &InterceptController) {
    let restored = load_rules(workspace_dir)
        .and_then(|rules| intercept.set_rules(rules).map_err(|e| e.to_string()));
    if let Err(err) = restored {
        eprintln!("penta: intercept rules not restored: {err}");
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct InterceptStatePayload {
    proxy_running: bool,
    requests_enabled: bool,
    responses_enabled: bool,
    rules: Vec<InterceptRule>,
    history: Vec<InterceptDecision>,
}

#[tauri::command]
pub(crate) async fn get_intercept_state(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<InterceptStatePayload, String> {
    let guard = state.active_proxy.lock().await;
    Ok(match guard.as_ref() {
        Some(proxy) => InterceptStatePayload {
            proxy_running: true,
            requests_enabled: proxy.intercept.phase_enabled(InterceptPhase::Request),
            responses_enabled: proxy.intercept.phase_enabled(InterceptPhase::Response),
            rules: proxy.intercept.rules(),
            history: proxy.intercept.history(),
        },
        None => InterceptStatePayload {
            proxy_running: false,
            requests_enabled: false,
            responses_enabled: false,
            rules: load_rules(&state.workspace_dir)?,
            history: Vec::new(),
        },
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

/// Validate, save and apply the ordered rule list. Rules are saved even while the proxy is off.
#[tauri::command]
pub(crate) async fn set_intercept_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
    rules: Vec<InterceptRule>,
) -> Result<Vec<InterceptRule>, String> {
    validate_intercept_rules(&rules).map_err(|e| e.to_string())?;
    let guard = state.active_proxy.lock().await;
    save_rules(&state.workspace_dir, &rules)?;
    if let Some(proxy) = guard.as_ref() {
        proxy
            .intercept
            .set_rules(rules.clone())
            .map_err(|e| e.to_string())?;
    }
    Ok(rules)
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
    save_rules(&state.workspace_dir, &proxy.intercept.rules())?;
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
    use penta_proxy::InterceptRuleAction;

    #[test]
    fn saved_rules_round_trip_in_order() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("penta-intercept-cmds-{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        assert!(load_rules(&dir)?.is_empty());
        let rules: Vec<InterceptRule> = serde_json::from_value(serde_json::json!([
            { "id": "a", "action": "exclude", "extensions": ["png"] },
            { "id": "b", "action": "include", "path_regex": "^/api", "enabled": false },
        ]))
        .map_err(|e| e.to_string())?;
        save_rules(&dir, &rules)?;
        let loaded = load_rules(&dir)?;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(loaded, rules);
        assert_eq!(loaded[0].action, InterceptRuleAction::Exclude);
        assert!(loaded[0].enabled);
        assert!(!loaded[1].enabled);
        Ok(())
    }
}

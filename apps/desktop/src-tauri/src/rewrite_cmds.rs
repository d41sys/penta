//! Match & replace rules and the `{{name}}` variables they use.
//!
//! Rules are compiled on every save, proxy running or not, so a bad pattern is refused with its
//! error instead of being stored and silently skipped later.

use std::collections::BTreeMap;
use std::sync::Arc;

use penta_core::{PersistedRewriteRule, WorkspaceStore};
use penta_proxy::{RewriteRule, validate_rewrite_rule};

use crate::{DesktopState, now_ms};

type State<'a> = tauri::State<'a, Arc<DesktopState>>;

/// Saved rules in priority order, plus one message per saved rule that cannot be used.
#[derive(Debug)]
struct RewriteRulesView {
    rules: Vec<RewriteRule>,
    problems: Vec<String>,
}

/// Compile `rule`, then store it. Nothing is stored when it does not compile.
fn persist_rule(store: &WorkspaceStore, rule: &RewriteRule) -> Result<(), String> {
    validate_rewrite_rule(rule).map_err(|e| e.to_string())?;
    let rule_json = serde_json::to_string(rule).map_err(|e| e.to_string())?;
    store
        .upsert_rewrite_rule(&PersistedRewriteRule {
            id: rule.id.clone(),
            name: rule.name.clone(),
            enabled: rule.enabled,
            priority: rule.priority,
            rule_json,
            updated_at_ms: now_ms(),
        })
        .map_err(|e| e.to_string())
}

fn rules_view(store: &WorkspaceStore) -> Result<RewriteRulesView, String> {
    let rows = store.list_rewrite_rules().map_err(|e| e.to_string())?;
    let mut rules = Vec::with_capacity(rows.len());
    let mut problems = Vec::new();
    for row in rows {
        match serde_json::from_str::<RewriteRule>(&row.rule_json) {
            Ok(rule) => {
                if let Err(err) = validate_rewrite_rule(&rule) {
                    problems.push(format!("'{}' is skipped by the proxy: {err}", row.name));
                }
                rules.push(rule);
            }
            Err(err) => problems.push(format!("'{}' could not be read: {err}", row.name)),
        }
    }
    rules.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    Ok(RewriteRulesView { rules, problems })
}

/// The error saving `rule` would hit, so the editor can show it before closing.
#[tauri::command]
pub(crate) fn validate_rewrite_rule_draft(rule: RewriteRule) -> Result<(), String> {
    validate_rewrite_rule(&rule).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn upsert_rewrite_rule(state: State<'_>, rule: RewriteRule) -> Result<(), String> {
    persist_rule(&state.store, &rule)?;
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.rewrite.upsert_rule(rule).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn list_rewrite_rules(state: State<'_>) -> Result<Vec<RewriteRule>, String> {
    rules_view(&state.store).map(|view| view.rules)
}

/// Saved rules the proxy cannot use (unreadable, or a pattern that no longer compiles).
#[tauri::command]
pub(crate) fn rewrite_rule_problems(state: State<'_>) -> Result<Vec<String>, String> {
    rules_view(&state.store).map(|view| view.problems)
}

#[tauri::command]
pub(crate) async fn delete_rewrite_rule(state: State<'_>, id: String) -> Result<bool, String> {
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.rewrite.remove_rule(&id);
    }
    state
        .store
        .delete_rewrite_rule(&id)
        .map_err(|e| e.to_string())
}

/// Workspace variables for `{{name}}` placeholders in match & replace rules.
#[tauri::command]
pub(crate) fn get_rewrite_variables(state: State<'_>) -> BTreeMap<String, String> {
    penta_proxy::load_rewrite_variables(&state.store)
}

#[tauri::command]
pub(crate) async fn set_rewrite_variables(
    state: State<'_>,
    variables: BTreeMap<String, String>,
) -> Result<(), String> {
    penta_proxy::save_rewrite_variables(&state.store, &variables)?;
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.rewrite.set_variables(variables);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_proxy::{RewriteAction, RewriteMatcher, RewritePhase};

    fn rule(pattern: &str) -> RewriteRule {
        RewriteRule {
            id: "r1".to_string(),
            name: "Mask token".to_string(),
            enabled: true,
            priority: 10,
            phase: RewritePhase::Response,
            matcher: RewriteMatcher::default(),
            actions: vec![RewriteAction::ReplaceBodyRegex {
                pattern: pattern.to_string(),
                replacement: "x".to_string(),
                literal: false,
            }],
        }
    }

    #[test]
    fn bad_pattern_is_refused_on_save_without_a_proxy() -> Result<(), String> {
        let store = WorkspaceStore::open_in_memory().map_err(|e| e.to_string())?;
        let err = persist_rule(&store, &rule("token=("))
            .err()
            .unwrap_or_default();
        assert!(err.contains("invalid regex in rule 'r1'"), "{err}");
        assert!(rules_view(&store)?.rules.is_empty(), "nothing stored");

        persist_rule(&store, &rule("token=\\w+"))?;
        let view = rules_view(&store)?;
        assert_eq!(view.rules.len(), 1);
        assert!(view.problems.is_empty());
        Ok(())
    }

    #[test]
    fn unusable_saved_rules_are_reported() -> Result<(), String> {
        let store = WorkspaceStore::open_in_memory().map_err(|e| e.to_string())?;
        let bad = rule("(");
        store
            .upsert_rewrite_rule(&PersistedRewriteRule {
                id: bad.id.clone(),
                name: bad.name.clone(),
                enabled: true,
                priority: 1,
                rule_json: serde_json::to_string(&bad).map_err(|e| e.to_string())?,
                updated_at_ms: 0,
            })
            .map_err(|e| e.to_string())?;
        store
            .upsert_rewrite_rule(&PersistedRewriteRule {
                id: "broken".to_string(),
                name: "Broken".to_string(),
                enabled: true,
                priority: 2,
                rule_json: "{not json".to_string(),
                updated_at_ms: 0,
            })
            .map_err(|e| e.to_string())?;
        let view = rules_view(&store)?;
        assert_eq!(
            view.rules.len(),
            1,
            "the bad pattern stays listed so it can be fixed"
        );
        assert_eq!(view.problems.len(), 2, "{:?}", view.problems);
        Ok(())
    }
}

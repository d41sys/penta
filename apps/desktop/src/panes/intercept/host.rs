//! The Proxy tools' calls into the workspace, the way the Tauri host makes them
//! (`intercept_cmds.rs`, `rewrite_cmds.rs`, `list_sse_events_cmd`, `list_luau_hooks_cmd`).
//! Each returns a `'static` future for `App::spawn`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use domain::{LuauHookRecord, PersistedRewriteRule, SseEventRecord, WorkspaceStore};
use proxy::{
    InterceptDecision, InterceptPhase, InterceptRule, PendingIntercept, QuickExclusion,
    RewriteRule, default_intercept_rules, load_rewrite_variables, save_rewrite_variables,
    validate_intercept_rules, validate_rewrite_rule,
};
use serde::{Deserialize, Serialize};
use weft::Strings;

use crate::host::Host;

const RULES_FILE: &str = "intercept-rules.json";
/// `list_sse_events_cmd` as `useSseEvents` asks for it.
const SSE_EVENTS: usize = 80;

const fn default_true() -> bool {
    true
}

/// `intercept-rules.json`, shared with the Penta app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    rules: Vec<InterceptRule>,
    #[serde(default = "default_true")]
    in_scope_only: bool,
}

fn rules_path(dir: &Path) -> PathBuf {
    dir.join(RULES_FILE)
}

fn load(dir: &Path, words: &Strings) -> Result<Saved, String> {
    match std::fs::read(rules_path(dir)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
            words.format(
                "intercept.rules.unreadable",
                &[("file", &RULES_FILE), ("error", &e)],
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Saved {
            rules: default_intercept_rules(),
            in_scope_only: true,
        }),
        Err(e) => Err(e.to_string()),
    }
}

fn save(dir: &Path, saved: &Saved) -> Result<(), String> {
    let path = rules_path(dir);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(saved).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// What `get_intercept_state` answers, plus the held messages.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub proxy_running: bool,
    pub enabled: bool,
    pub requests: bool,
    pub responses: bool,
    pub in_scope_only: bool,
    pub rules: Vec<InterceptRule>,
    /// Newest first.
    pub history: Vec<InterceptDecision>,
    pub queue_full_forwarded: u64,
    pub pending: Vec<PendingIntercept>,
}

/// Saved match & replace rules in the order the proxy applies them, and one problem per saved
/// rule it cannot use.
#[derive(Debug, Clone, Default)]
pub struct RewriteRules {
    pub rules: Vec<RewriteRule>,
    pub problems: Vec<RewriteProblem>,
}

/// Why saved rules are not applied; the pane words it.
#[derive(Debug, Clone)]
pub enum RewriteProblem {
    /// A rule the proxy cannot compile.
    Skipped { name: String, error: String },
    /// A stored rule that does not parse.
    Unreadable { name: String, error: String },
    /// The rules could not be read at all.
    Read(String),
}

fn rewrite_view(store: &WorkspaceStore) -> Result<RewriteRules, String> {
    let rows = store.list_rewrite_rules().map_err(|e| e.to_string())?;
    let mut view = RewriteRules::default();
    for row in rows {
        match serde_json::from_str::<RewriteRule>(&row.rule_json) {
            Ok(rule) => {
                if let Err(err) = validate_rewrite_rule(&rule) {
                    view.problems.push(RewriteProblem::Skipped {
                        name: row.name,
                        error: err.to_string(),
                    });
                }
                view.rules.push(rule);
            }
            Err(err) => view.problems.push(RewriteProblem::Unreadable {
                name: row.name,
                error: err.to_string(),
            }),
        }
    }
    view.rules
        .sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    Ok(view)
}

impl Host {
    /// The intercept switches, rules, decision history and held messages; from the saved file
    /// while the proxy is stopped.
    pub fn intercept_state(
        &self,
    ) -> impl Future<Output = Result<Snapshot, String>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        let dir = self.workspace_dir.clone();
        let words = crate::i18n::words();
        async move {
            let guard = proxy.lock().await;
            Ok(match guard.as_ref() {
                Some(p) => {
                    let c = &p.intercept;
                    Snapshot {
                        proxy_running: true,
                        enabled: c.is_enabled(),
                        requests: c.phase_enabled(InterceptPhase::Request),
                        responses: c.phase_enabled(InterceptPhase::Response),
                        in_scope_only: c.in_scope_only(),
                        rules: c.rules(),
                        history: c.history(),
                        queue_full_forwarded: c.queue_full_forwarded(),
                        pending: c.list_pending(),
                    }
                }
                None => {
                    let saved = load(&dir, &words)?;
                    Snapshot {
                        in_scope_only: saved.in_scope_only,
                        rules: saved.rules,
                        ..Snapshot::default()
                    }
                }
            })
        }
    }

    /// Validate, save and apply the ordered rule list (`set_intercept_rules`); saved while the
    /// proxy is off too.
    pub fn save_intercept_rules(
        &self,
        rules: Vec<InterceptRule>,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        let dir = self.workspace_dir.clone();
        let words = crate::i18n::words();
        async move {
            validate_intercept_rules(&rules).map_err(|e| e.to_string())?;
            let guard = proxy.lock().await;
            let saved = Saved {
                rules: rules.clone(),
                ..load(&dir, &words)?
            };
            save(&dir, &saved)?;
            if let Some(p) = guard.as_ref() {
                p.intercept.set_rules(rules).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
    }

    /// Save and apply "In scope only" (`set_intercept_in_scope_only`).
    pub fn save_intercept_in_scope_only(
        &self,
        on: bool,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        let dir = self.workspace_dir.clone();
        let words = crate::i18n::words();
        async move {
            let guard = proxy.lock().await;
            let saved = Saved {
                in_scope_only: on,
                ..load(&dir, &words)?
            };
            save(&dir, &saved)?;
            if let Some(p) = guard.as_ref() {
                p.intercept.set_in_scope_only(on);
            }
            Ok(())
        }
    }

    /// Exclude a held message's host, directory or extension from now on, forward it, and save
    /// the rules (`add_intercept_quick_exclusion`).
    pub fn intercept_quick_exclusion(
        &self,
        id: u64,
        kind: QuickExclusion,
    ) -> impl Future<Output = Result<InterceptRule, String>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        let dir = self.workspace_dir.clone();
        // Said here, on the window's thread: the future runs on another.
        let not_running = crate::i18n::text("intercept.not_running");
        let gone = crate::i18n::format(
            match kind {
                QuickExclusion::Host | QuickExclusion::Directory => "intercept.no_longer_pending",
                QuickExclusion::Extension => "intercept.no_extension",
            },
            &[("id", &id)],
        );
        async move {
            let guard = proxy.lock().await;
            let p = guard.as_ref().ok_or(not_running)?;
            let rule = p.intercept.add_quick_exclusion(id, kind).ok_or(gone)?;
            save(
                &dir,
                &Saved {
                    rules: p.intercept.rules(),
                    in_scope_only: p.intercept.in_scope_only(),
                },
            )?;
            Ok(rule)
        }
    }

    /// Forward (`drop == false`) or drop every held message; how many were resolved.
    pub fn intercept_resolve_all(
        &self,
        drop: bool,
    ) -> impl Future<Output = usize> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        async move {
            proxy.lock().await.as_ref().map_or(0, |p| {
                if drop {
                    p.intercept.drop_all()
                } else {
                    p.intercept.forward_all()
                }
            })
        }
    }

    pub fn clear_intercept_history(&self) -> impl Future<Output = ()> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        async move {
            if let Some(p) = proxy.lock().await.as_ref() {
                p.intercept.clear_history();
            }
        }
    }

    pub fn rewrite_rules(
        &self,
    ) -> impl Future<Output = Result<RewriteRules, String>> + Send + 'static {
        let store = self.store.clone();
        async move { rewrite_view(&store) }
    }

    /// Compile, store, and hand to the running proxy (`upsert_rewrite_rule`).
    pub fn upsert_rewrite_rules(
        &self,
        rules: Vec<RewriteRule>,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let proxy = Arc::clone(&self.proxy);
        async move {
            for rule in rules {
                validate_rewrite_rule(&rule).map_err(|e| e.to_string())?;
                let rule_json = serde_json::to_string(&rule).map_err(|e| e.to_string())?;
                store
                    .upsert_rewrite_rule(&PersistedRewriteRule {
                        id: rule.id.clone(),
                        name: rule.name.clone(),
                        enabled: rule.enabled,
                        priority: rule.priority,
                        rule_json,
                        updated_at_ms: now_ms(),
                    })
                    .map_err(|e| e.to_string())?;
                if let Some(p) = proxy.lock().await.as_ref() {
                    p.rewrite.upsert_rule(rule).map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        }
    }

    pub fn delete_rewrite_rule(
        &self,
        id: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let proxy = Arc::clone(&self.proxy);
        async move {
            if let Some(p) = proxy.lock().await.as_ref() {
                p.rewrite.remove_rule(&id);
            }
            store
                .delete_rewrite_rule(&id)
                .map(drop)
                .map_err(|e| e.to_string())
        }
    }

    pub fn rewrite_variables(
        &self,
    ) -> impl Future<Output = BTreeMap<String, String>> + Send + 'static {
        let store = self.store.clone();
        async move { load_rewrite_variables(&store) }
    }

    pub fn save_rewrite_variables(
        &self,
        variables: BTreeMap<String, String>,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let proxy = Arc::clone(&self.proxy);
        async move {
            save_rewrite_variables(&store, &variables)?;
            if let Some(p) = proxy.lock().await.as_ref() {
                p.rewrite.set_variables(variables);
            }
            Ok(())
        }
    }

    /// The newest server-sent events.
    pub fn sse_events(
        &self,
    ) -> impl Future<Output = Result<Vec<SseEventRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        async move { store.list_sse_events(SSE_EVENTS).map_err(|e| e.to_string()) }
    }

    pub fn luau_hooks(
        &self,
    ) -> impl Future<Output = Result<Vec<LuauHookRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        async move { store.list_luau_hooks().map_err(|e| e.to_string()) }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_rules_file_round_trips_and_defaults_like_the_penta_app() {
        let dir = std::env::temp_dir().join(format!("penta-weft-icp-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fresh = load(&dir, &crate::i18n::words()).unwrap();
        assert!(fresh.in_scope_only);
        assert_eq!(fresh.rules, default_intercept_rules());
        std::fs::write(rules_path(&dir), br#"{"rules":[]}"#).unwrap();
        assert!(load(&dir, &crate::i18n::words()).unwrap().in_scope_only);
        let saved = Saved {
            rules: Vec::new(),
            in_scope_only: false,
        };
        save(&dir, &saved).unwrap();
        assert_eq!(load(&dir, &crate::i18n::words()).unwrap(), saved);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

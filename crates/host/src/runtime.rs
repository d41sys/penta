//! A workspace opened without a window: its store, blobs, event bus, scope and engagement.
//!
//! The desktop, the CLI and the daemon read the saved scope the same way, so a job in the
//! daemon is held to what the operator configured in Settings.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent::{ApprovalInbox, BreakerRegistry};
use domain::{BlobStore, EventBus, WorkspaceLayout, WorkspaceStore, load_manifest};
use policy::{EgressPacer, Engagement, NoiseProfile, ScopePolicy, ScopeRule};
use serde::{Deserialize, Serialize};

/// Workspace KV key holding the scope saved from Settings.
pub const SCOPE_KV: &str = "desktop_scope";
/// Workspace KV key holding the proxy listener settings, including upstream routing.
pub const LISTENER_KV: &str = "proxy_listener_json";
const NOISE_PROFILE_KV: &str = "noise_profile";

/// The scope as Settings saves it.
#[derive(Debug, Serialize, Deserialize)]
pub struct StoredScope {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub allow_loopback_lab: bool,
    #[serde(default)]
    pub rules: Vec<ScopeRule>,
}

/// The engagement record in the workspace's `penta.yaml`, if any. Agent runs need an active one.
#[must_use]
pub fn workspace_engagement(workspace_dir: &Path) -> Option<Arc<Engagement>> {
    load_manifest(&WorkspaceLayout::from_root(workspace_dir))
        .ok()?
        .engagement
        .map(Arc::new)
}

fn yaml_requests_passive_only_lock(raw_yaml: &str) -> bool {
    raw_yaml.lines().any(|line| {
        let no_comment = line.split('#').next().unwrap_or("");
        let Some((key, val)) = no_comment.split_once(':') else {
            return false;
        };
        key.trim() == "passive_only_lock" && val.trim().eq_ignore_ascii_case("true")
    })
}

fn load_startup_scope_policy(workspace_dir: &Path) -> ScopePolicy {
    let layout = WorkspaceLayout::from_root(workspace_dir);
    if !layout.config_file.is_file() {
        return ScopePolicy::default();
    }
    let Ok(manifest) = load_manifest(&layout) else {
        return ScopePolicy::default();
    };
    if manifest.engagement.is_some() {
        // The engagement record decides the scope.
        return manifest.scope_policy();
    }
    let passive_lock = std::fs::read_to_string(&layout.config_file)
        .map(|raw| yaml_requests_passive_only_lock(&raw))
        .unwrap_or(false);
    ScopePolicy::new(
        manifest.scope.allow,
        manifest.scope.deny,
        manifest.scope.allow_loopback_lab,
    )
    .with_passive_only_lock(passive_lock)
}

/// Scope saved from Settings wins over `penta.yaml`; the yaml's passive-only lock is kept.
#[must_use]
pub fn load_workspace_scope(workspace_dir: &Path, store: &WorkspaceStore) -> ScopePolicy {
    let base = load_startup_scope_policy(workspace_dir);
    match store
        .get_kv(SCOPE_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<StoredScope>(&raw).ok())
    {
        // With an engagement record its targets are the scope; only the saved rules carry over.
        Some(saved) if workspace_engagement(workspace_dir).is_some() => {
            base.with_rules(saved.rules)
        }
        Some(saved) => rebuild_scope_preserving_safety(
            &base.with_rules(saved.rules),
            saved.allow,
            saved.deny,
            saved.allow_loopback_lab,
        ),
        None => base,
    }
}

/// Replace the host lists; the passive-only lock and rules of `current` are kept.
#[must_use]
pub fn rebuild_scope_preserving_safety(
    current: &ScopePolicy,
    allow: Vec<String>,
    deny: Vec<String>,
    allow_loopback_lab: bool,
) -> ScopePolicy {
    let clean = |hosts: Vec<String>| -> Vec<String> {
        hosts
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let rebuilt = ScopePolicy::new(clean(allow), clean(deny), allow_loopback_lab)
        .with_passive_only_lock(current.passive_only_lock())
        .with_rules(current.rules().to_vec());
    match current.expires_at_ms() {
        Some(end) => rebuilt.with_expiry(end),
        None => rebuilt,
    }
}

fn saved_listener(store: &WorkspaceStore) -> Result<Option<serde_json::Value>, String> {
    store
        .get_kv(LISTENER_KV)
        .map_err(|e| e.to_string())?
        .map(|raw| {
            serde_json::from_str(&raw)
                .map_err(|e| format!("saved proxy listener settings are unreadable: {e}"))
        })
        .transpose()
}

/// Saved upstream routing, which a host without the proxy cannot apply. Going ahead without it
/// would dial the target directly, so a non-empty answer refuses the proxy start, the send and
/// a background job.
pub fn unapplied_routing(store: &WorkspaceStore) -> Result<Vec<&'static str>, String> {
    let mut found = Vec::new();
    match saved_listener(store)? {
        Some(saved) => {
            let enabled =
                |v: &serde_json::Value| v.get("enabled").and_then(|e| e.as_bool()) == Some(true);
            let rules = saved.get("upstream_rules").and_then(|v| v.as_array());
            if rules.is_some_and(|rules| rules.iter().any(enabled)) {
                found.push("upstream proxy rules");
            }
        }
        // Before the first save the desktop routes through the legacy pool's enabled entries.
        None => {
            let pool = store.list_proxy_pool().map_err(|e| e.to_string())?;
            if pool.iter().any(|entry| entry.enabled) {
                found.push("upstream proxy pool");
            }
        }
    }
    Ok(found)
}

/// A hash of what a job is allowed to touch: the scope's hosts, rules and expiry plus the
/// engagement record. A resumed job refuses to continue when it changed.
#[must_use]
pub fn scope_hash(scope: &ScopePolicy, engagement: Option<&Engagement>) -> String {
    let doc = serde_json::json!({
        "allow": scope.allow_hosts(),
        "deny": scope.deny_hosts(),
        "loopback_lab": scope.allow_loopback_lab(),
        "rules": scope.rules(),
        "passive_only": scope.passive_only_lock(),
        "expires": scope.expires_at_ms(),
        "engagement": engagement,
    });
    blake3::hash(doc.to_string().as_bytes())
        .to_hex()
        .to_string()
}

/// A workspace opened for background work.
#[derive(Debug)]
pub struct WorkspaceRuntime {
    pub dir: PathBuf,
    pub store: WorkspaceStore,
    pub blobs: BlobStore,
    pub bus: EventBus,
    pub pacer: Arc<EgressPacer>,
    pub breakers: BreakerRegistry,
    pub inbox: Arc<ApprovalInbox>,
}

impl WorkspaceRuntime {
    /// Open the workspace data directory `dir`.
    ///
    /// # Errors
    /// The directory is not a workspace or its database cannot be opened.
    pub fn open(dir: &Path) -> Result<Arc<Self>, String> {
        if !dir.is_dir() {
            return Err(format!("'{}' is not a folder", dir.display()));
        }
        let layout = WorkspaceLayout::from_root(dir);
        let legacy_db = dir.join("workspace.db");
        let db_path = if legacy_db.exists() || !layout.config_file.exists() {
            legacy_db
        } else {
            layout.db_file.clone()
        };
        let store = WorkspaceStore::open(&db_path)
            .map_err(|e| format!("cannot open the workspace database: {e}"))?;
        let blobs = BlobStore::open(&layout.blobs_dir)
            .map_err(|e| format!("cannot open the workspace blobs: {e}"))?;
        let bus = EventBus::new();
        let breakers = BreakerRegistry::default();
        breakers.load_from_store(&store);
        let inbox = ApprovalInbox::new(store.clone(), bus.clone());
        Ok(Arc::new(Self {
            dir: dir.to_path_buf(),
            pacer: Arc::new(EgressPacer::from_profile(NoiseProfile::default())),
            breakers,
            inbox,
            store,
            blobs,
            bus,
        }))
    }

    /// The noise profile saved in Settings.
    #[must_use]
    pub fn noise_profile(&self) -> NoiseProfile {
        let raw = self
            .store
            .get_kv(NOISE_PROFILE_KV)
            .ok()
            .flatten()
            .unwrap_or_else(|| "balanced".to_string());
        NoiseProfile::from_str_lossy(&raw)
    }

    /// The scope as configured right now.
    #[must_use]
    pub fn scope(&self) -> ScopePolicy {
        load_workspace_scope(&self.dir, &self.store)
    }

    /// The engagement record as it is right now.
    #[must_use]
    pub fn engagement(&self) -> Option<Arc<Engagement>> {
        workspace_engagement(&self.dir)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_scope_hash_changes_with_the_scope() {
        let a = ScopePolicy::new(vec!["a.test".into()], vec![], false);
        let b = ScopePolicy::new(vec!["a.test".into(), "b.test".into()], vec![], false);
        assert_eq!(scope_hash(&a, None), scope_hash(&a, None));
        assert_ne!(scope_hash(&a, None), scope_hash(&b, None));
    }
}

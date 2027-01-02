//! Taking over a signed scope, and letting go of it, as the desktop app and `penta-cli scope`
//! both do.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{
    WorkspaceLayout, WorkspaceScopeConfig, WorkspaceStore, load_manifest, set_manifest_scope,
};
use policy::{
    Damaged, EngagementScopeSpec, SAVED_SCOPE_KEY, SIGNED_SCOPE_KEY, SavedScope, ScopePolicy,
    ScopeRule, ScopeRuleKind, SignedEngagementScope,
};

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// What a workspace denies beside a signed scope.
#[derive(Debug)]
pub struct DeniedBeside {
    pub hosts: Vec<String>,
    /// The exclude rules.
    pub rules: Vec<ScopeRule>,
}

/// The hosts `penta.yaml` or the saved scope denies and `spec` does not, and the exclude rules:
/// what taking over `spec` keeps denied.
pub fn denied_beside(
    layout: &WorkspaceLayout,
    store: &WorkspaceStore,
    spec: &EngagementScopeSpec,
) -> Result<DeniedBeside, String> {
    policy::check_host_entries(&spec.allow_hosts, &spec.deny_hosts)
        .map_err(|e| format!("this signed scope cannot be used: {e}"))?;
    let mut hosts = match load_manifest(layout) {
        Ok(manifest) => manifest.scope.deny,
        // A workspace of the desktop app may have no penta.yaml.
        Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(err) => return Err(format!("penta.yaml cannot be read: {err}")),
    };
    let saved = match store.get_kv(SAVED_SCOPE_KEY).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str::<SavedScope>(&raw)
            .map_err(|e| format!("the saved scope cannot be read: {e}"))?,
        None => SavedScope::default(),
    };
    hosts.extend(saved.hosts.into_iter().flat_map(|saved| saved.deny));
    // Written as a policy compares them.
    let written = |hosts: Vec<String>| {
        ScopePolicy::new(Vec::new(), hosts, false)
            .deny_hosts()
            .to_vec()
    };
    let signed = written(spec.deny_hosts.clone());
    let mut hosts = written(hosts);
    hosts.retain(|host| !host.is_empty() && !signed.contains(host));
    hosts.sort();
    hosts.dedup();
    let mut rules = saved.rules;
    rules.retain(|rule| rule.spec().kind == ScopeRuleKind::Exclude);
    Ok(DeniedBeside { hosts, rules })
}

/// Make `signed` the scope of a workspace: its hosts replace those allowed in `penta.yaml` and
/// the saved scope, and the include rules go. What was denied stays denied
/// ([`denied_beside`]). Its passive-only lock is not written anywhere: the policy reads it from
/// the signed scope, and it goes with it. One already in `penta.yaml` stays.
///
/// That the workspace is held is recorded first and the signed scope stored next, so that a
/// failure on the way leaves a workspace that sends nothing or is held to the dates, never new
/// hosts without dates.
pub fn take_signed_scope(
    layout: &WorkspaceLayout,
    store: &WorkspaceStore,
    signed: &SignedEngagementScope,
) -> Result<(), String> {
    let record = signed.to_json().map_err(|e| e.to_string())?;
    let spec = &signed.spec;
    let beside = denied_beside(layout, store, spec)?;
    let mut deny = spec.deny_hosts.clone();
    deny.extend(beside.hosts);
    let mut saved = spec.saved_scope();
    if let Some(hosts) = &mut saved.hosts {
        hosts.deny.clone_from(&deny);
    }
    saved.rules = beside.rules;
    let saved = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
    policy::hold_workspace(&layout.root, signed)
        .map_err(|e| format!("Penta cannot record that this workspace is held: {e}"))?;
    for (key, value) in [(SIGNED_SCOPE_KEY, record), (SAVED_SCOPE_KEY, saved)] {
        store
            .set_kv(key, &value, now_ms())
            .map_err(|e| e.to_string())?;
    }
    match set_manifest_scope(
        layout,
        &WorkspaceScopeConfig {
            allow: spec.allow_hosts.clone(),
            deny,
            allow_loopback_lab: spec.allow_loopback_lab,
            passive_only_lock: false,
        },
    ) {
        // A workspace of the desktop app may have no penta.yaml; the saved scope is its scope.
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done.map_err(|e| format!("penta.yaml was not changed: {e}")),
    }
}

/// Stop holding a workspace to its signed scope, for a person who confirmed it. The hosts stay.
/// Returns whether it had one.
///
/// The record goes first: when that fails nothing was changed, and when the signed scope cannot
/// be deleted after it, the workspace is still held and recorded again at the next look.
pub fn drop_signed_scope(layout: &WorkspaceLayout, store: &WorkspaceStore) -> Result<bool, String> {
    let had = store
        .get_kv(SIGNED_SCOPE_KEY)
        .map_err(|e| e.to_string())?
        .is_some();
    let release = || {
        policy::release_workspace(&layout.root, Damaged::SetAside)
            .map_err(|e| format!("this workspace still counts as held: {e}"))
    };
    let held = release()?;
    store
        .delete_kv(SIGNED_SCOPE_KEY)
        .map_err(|e| e.to_string())?;
    // Another process that looked in between recorded it again.
    release()?;
    Ok(had || held)
}

/// A workspace was just made in this folder: that one deleted from it was held to a signed scope
/// says nothing about the new one.
pub fn forget_deleted_workspace(layout: &WorkspaceLayout) {
    // When it cannot be forgotten the new workspace sends nothing and says how to go on; a
    // record that cannot be read holds no workspace without a signed scope.
    let _ = policy::release_workspace(&layout.root, Damaged::Refuse);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use domain::init_workspace;
    use policy::{ActionRisk, PolicyDecision, SigningKeyPair};

    use super::*;

    #[test]
    fn a_signed_scope_keeps_what_was_denied_and_takes_its_lock_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let layout = init_workspace(&dir.path().join("ws"), "lab", &[]).unwrap();
        let store = WorkspaceStore::open(&layout.db_file).unwrap();
        let denied = WorkspaceScopeConfig {
            deny: vec!["Pay.shop.example".to_string()],
            ..load_manifest(&layout).unwrap().scope
        };
        set_manifest_scope(&layout, &denied).unwrap();
        let saved = serde_json::json!({
            "allow": ["old.example"],
            "deny": ["ads.shop.example"],
            "allow_loopback_lab": false,
            "rules": [
                { "kind": "exclude", "host": "shop.example", "path": "/logout" },
                { "kind": "include", "host": "old.example" },
            ],
        });
        store
            .set_kv(SAVED_SCOPE_KEY, &saved.to_string(), now_ms())
            .unwrap();
        let signed = policy::sign_engagement_scope(
            EngagementScopeSpec {
                engagement_id: "ENG-1".to_string(),
                issuer: "Shop".to_string(),
                not_before_ms: now_ms() - 60_000,
                not_after_ms: now_ms() + 3_600_000,
                allow_hosts: vec!["shop.example".to_string(), "pay.shop.example".to_string()],
                deny_hosts: vec!["db.shop.example".to_string()],
                allow_loopback_lab: false,
                passive_only_lock: true,
            },
            &SigningKeyPair::generate(),
        )
        .unwrap();
        policy::trust_scope_signer(&signed).unwrap();
        let scope = || {
            let manifest = load_manifest(&layout).unwrap().scope;
            let raw = store.get_kv(SAVED_SCOPE_KEY).unwrap().unwrap();
            let saved: SavedScope = serde_json::from_str(&raw).unwrap();
            assert_eq!(saved.hosts.unwrap().deny, manifest.deny);
            ScopePolicy::new(manifest.allow, manifest.deny, false)
                .with_rules(saved.rules)
                .with_passive_only_lock(manifest.passive_only_lock)
                .with_signed_scope(&layout.root, store.get_kv(SIGNED_SCOPE_KEY))
        };

        take_signed_scope(&layout, &store, &signed).unwrap();
        let held = scope();
        assert!(held.is_as_signed());
        assert!(held.passive_only_lock());
        for url in [
            "https://pay.shop.example/",
            "https://ads.shop.example/",
            "https://db.shop.example/",
            "https://shop.example/logout",
            "https://old.example/",
        ] {
            assert!(
                matches!(
                    held.evaluate_url(url, ActionRisk::Passive),
                    PolicyDecision::Deny { .. }
                ),
                "{url}"
            );
        }
        assert_eq!(
            held.evaluate_url("https://shop.example/", ActionRisk::Passive),
            PolicyDecision::Allow
        );

        assert!(drop_signed_scope(&layout, &store).unwrap());
        let free = scope();
        assert!(!free.passive_only_lock());
        assert!(
            free.deny_hosts()
                .iter()
                .any(|host| host == "pay.shop.example")
        );
    }
}

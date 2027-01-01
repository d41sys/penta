//! Taking over a signed scope, and letting go of it, as the desktop app and `penta-cli scope`
//! both do.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{WorkspaceLayout, WorkspaceScopeConfig, WorkspaceStore, set_manifest_scope};
use policy::{SAVED_SCOPE_KEY, SIGNED_SCOPE_KEY, SignedEngagementScope};

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Make `signed` the scope of a workspace: its hosts replace those in `penta.yaml` and the
/// saved scope, and the advanced rules go. A passive-only lock already set stays.
///
/// The signed scope is stored first, so that a failure on the way leaves a workspace held to
/// its dates with hosts that are not as signed, never new hosts without dates.
pub fn take_signed_scope(
    layout: &WorkspaceLayout,
    store: &WorkspaceStore,
    signed: &SignedEngagementScope,
) -> Result<(), String> {
    let record = signed.to_json().map_err(|e| e.to_string())?;
    let saved = serde_json::to_string(&signed.spec.saved_scope()).map_err(|e| e.to_string())?;
    for (key, value) in [(SIGNED_SCOPE_KEY, record), (SAVED_SCOPE_KEY, saved)] {
        store
            .set_kv(key, &value, now_ms())
            .map_err(|e| e.to_string())?;
    }
    let spec = &signed.spec;
    match set_manifest_scope(
        layout,
        &WorkspaceScopeConfig {
            allow: spec.allow_hosts.clone(),
            deny: spec.deny_hosts.clone(),
            allow_loopback_lab: spec.allow_loopback_lab,
            passive_only_lock: spec.passive_only_lock,
        },
    ) {
        // A workspace of the desktop app may have no penta.yaml; the saved scope is its scope.
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done.map_err(|e| format!("penta.yaml was not changed: {e}")),
    }
}

/// Stop holding a workspace to its signed scope. The hosts stay. Returns whether it had one.
pub fn drop_signed_scope(store: &WorkspaceStore) -> Result<bool, String> {
    let had = store
        .get_kv(SIGNED_SCOPE_KEY)
        .map_err(|e| e.to_string())?
        .is_some();
    store
        .delete_kv(SIGNED_SCOPE_KEY)
        .map_err(|e| e.to_string())?;
    Ok(had)
}

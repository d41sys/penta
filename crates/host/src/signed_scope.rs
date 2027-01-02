//! Taking over a signed scope, and letting go of it, as the desktop app and `penta-cli scope`
//! both do.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{WorkspaceLayout, WorkspaceScopeConfig, WorkspaceStore, set_manifest_scope};
use policy::{Damaged, SAVED_SCOPE_KEY, SIGNED_SCOPE_KEY, SignedEngagementScope};

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Make `signed` the scope of a workspace: its hosts replace those in `penta.yaml` and the
/// saved scope, and the advanced rules go. A passive-only lock already set stays.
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
    let saved = serde_json::to_string(&signed.spec.saved_scope()).map_err(|e| e.to_string())?;
    policy::hold_workspace(&layout.root, signed)
        .map_err(|e| format!("Penta cannot record that this workspace is held: {e}"))?;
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

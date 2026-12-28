//! What a restored workspace still needs from the person.

use std::path::Path;

use proxy::{LISTENER_SETTINGS_KEY, ListenerSettings};

/// The proxy passwords and client certificates the workspace restored into `dir` has rules for
/// and no secret of: archives never carry them. Rules that are off until the person allows them
/// here count too.
pub fn missing_secrets(dir: &Path) -> Result<Vec<String>, String> {
    let mut missing = Vec::new();
    for name in ["workspace.sqlite", "workspace.db"] {
        let db = dir.join(name);
        if !db.is_file() {
            continue;
        }
        let saved = domain::WorkspaceStore::peek_stored_kv(&db, LISTENER_SETTINGS_KEY)
            .map_err(|e| format!("restored, but cannot read its proxy settings: {e}"))?;
        if let Some(settings) =
            saved.and_then(|raw| serde_json::from_str::<ListenerSettings>(&raw).ok())
        {
            missing.extend(settings.missing_secrets(dir));
        }
    }
    missing.dedup();
    Ok(missing)
}

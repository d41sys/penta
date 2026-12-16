//! What the TLS tab keeps in the workspace: per target, up to [`MAX_HISTORY`] assessments,
//! newest first, each target's list as one JSON value in the key-value table, and the list of
//! targets as another.

use std::sync::Mutex;

use penta_core::WorkspaceStore;
use penta_proxy::TlsAssessment;

/// Assessments kept per target.
pub const MAX_HISTORY: usize = 20;
/// Targets kept; the one least recently assessed goes first.
pub const MAX_TARGETS: usize = 200;

const INDEX_KEY: &str = "blue_crypto.tls.targets.v1";

/// Serialises read-modify-write of the lists: two assessments finishing together must both
/// land.
static WRITE_LOCK: Mutex<()> = Mutex::new(());

fn key(target: &str) -> String {
    format!("blue_crypto.tls.v1:{target}")
}

/// The assessments of `target`, newest first.
pub fn history(store: &WorkspaceStore, target: &str) -> Result<Vec<TlsAssessment>, String> {
    match store.get_kv(&key(target)).map_err(|e| e.to_string())? {
        None => Ok(Vec::new()),
        Some(json) => serde_json::from_str(&json)
            .map_err(|e| format!("The saved assessments of {target} are not readable: {e}")),
    }
}

/// Every target assessed, most recent first.
pub fn targets(store: &WorkspaceStore) -> Result<Vec<String>, String> {
    match store.get_kv(INDEX_KEY).map_err(|e| e.to_string())? {
        None => Ok(Vec::new()),
        Some(json) => serde_json::from_str(&json)
            .map_err(|e| format!("The saved list of targets is not readable: {e}")),
    }
}

/// The newest assessment of each of `targets`, in that order; a target that cannot be read is
/// left out.
pub fn latest(store: &WorkspaceStore, targets: &[String]) -> Vec<TlsAssessment> {
    targets
        .iter()
        .filter_map(|t| history(store, t).ok()?.into_iter().next())
        .collect()
}

/// Puts `a` first in its target's history and its target first in the list. Returns the
/// target's history and the list of targets.
pub fn append(
    store: &WorkspaceStore,
    a: &TlsAssessment,
    now_ms: i64,
) -> Result<(Vec<TlsAssessment>, Vec<String>), String> {
    let _guard = WRITE_LOCK.lock().map_err(|e| e.to_string())?;
    let target = a.target();
    let mut saved = history(store, &target)?;
    saved.insert(0, a.clone());
    saved.truncate(MAX_HISTORY);
    let mut list = targets(store)?;
    list.retain(|t| *t != target);
    list.insert(0, target.clone());
    let dropped: Vec<String> = list.split_off(list.len().min(MAX_TARGETS));
    put(store, &key(&target), &saved, now_ms)?;
    put(store, INDEX_KEY, &list, now_ms)?;
    for gone in dropped {
        put(store, &key(&gone), &Vec::<TlsAssessment>::new(), now_ms)?;
    }
    Ok((saved, list))
}

fn put<T: serde::Serialize>(
    store: &WorkspaceStore,
    key: &str,
    value: &T,
    now_ms: i64,
) -> Result<(), String> {
    let json = serde_json::to_string(value).map_err(|e| e.to_string())?;
    store.set_kv(key, &json, now_ms).map_err(|e| e.to_string())
}

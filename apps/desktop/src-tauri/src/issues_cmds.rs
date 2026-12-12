//! Issues pane commands: issue listing with triage and proof locations, bulk triage and delete,
//! saving rendered reports into the workspace `reports/` folder, and session handling rules.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use penta_core::FindingRecord;
use penta_proxy::session_rules::{self, SessionRule};
use serde::Serialize;

use crate::DesktopState;

/// Triage states an issue can be put in. `pending` is shown as "New".
const TRIAGE_STATES: &[&str] = &[
    "pending",
    "confirmed",
    "false_positive",
    "fixed",
    "duplicate",
];

const REPORT_EXTENSIONS: &[&str] = &["html", "xml", "json"];
const MAX_REPORT_NAME_LEN: usize = 120;

#[derive(Debug, Serialize)]
pub(crate) struct IssueRow {
    #[serde(flatten)]
    finding: FindingRecord,
    triage_state: String,
    poe_level: String,
    verification_note: String,
    /// Host and path of the primary proof exchange, when it is still recorded.
    host: Option<String>,
    path: Option<String>,
    /// Exchanges bound to the issue as evidence, newest first.
    bound_traffic_ids: Vec<i64>,
}

#[tauri::command]
pub(crate) fn list_issues(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<IssueRow>, String> {
    let store = &state.store;
    let findings = store.list_findings().map_err(|e| e.to_string())?;
    let mut triages: HashMap<String, (String, String, String)> = store
        .list_finding_triages()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|t| {
            (
                t.finding_id,
                (t.triage_status, t.poe_level, t.verification_note),
            )
        })
        .collect();
    let mut bound: HashMap<String, Vec<i64>> = HashMap::new();
    for ev in store
        .list_finding_evidence(None)
        .map_err(|e| e.to_string())?
    {
        bound.entry(ev.finding_id).or_default().push(ev.traffic_id);
    }
    let mut locations: BTreeMap<i64, Option<(String, String)>> = BTreeMap::new();
    findings
        .into_iter()
        .map(|finding| {
            let location = match finding.traffic_id {
                Some(id) => match locations.get(&id) {
                    Some(hit) => hit.clone(),
                    None => {
                        let hit = store
                            .get_traffic_by_id(id)
                            .map_err(|e| e.to_string())?
                            .map(|r| (r.host, r.path));
                        locations.insert(id, hit.clone());
                        hit
                    }
                },
                None => None,
            };
            let (triage_state, poe_level, verification_note) = triages
                .remove(&finding.id)
                .unwrap_or_else(|| ("pending".to_string(), "L1".to_string(), String::new()));
            let bound_traffic_ids = bound.remove(&finding.id).unwrap_or_default();
            let (host, path) = location.unzip();
            Ok(IssueRow {
                finding,
                triage_state,
                poe_level,
                verification_note,
                host,
                path,
                bound_traffic_ids,
            })
        })
        .collect()
}

#[tauri::command]
pub(crate) fn set_issues_triage_state(
    state: tauri::State<'_, Arc<DesktopState>>,
    ids: Vec<String>,
    triage_state: String,
) -> Result<usize, String> {
    if !TRIAGE_STATES.contains(&triage_state.as_str()) {
        return Err(format!("unknown triage state '{triage_state}'"));
    }
    state
        .store
        .set_findings_triage_state(&ids, &triage_state)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn delete_issues(
    state: tauri::State<'_, Arc<DesktopState>>,
    ids: Vec<String>,
) -> Result<usize, String> {
    state.store.delete_findings(&ids).map_err(|e| e.to_string())
}

/// Path inside `<workspace>/reports/` for `file_name`, which must be a plain file name made of
/// letters, digits, `.`, `_` and `-`, ending in `.html`, `.xml` or `.json`.
fn report_path(workspace_dir: &Path, file_name: &str) -> Result<PathBuf, String> {
    let valid_chars = file_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let extension_ok = file_name
        .rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && REPORT_EXTENSIONS.contains(&ext));
    if !valid_chars
        || !extension_ok
        || file_name.starts_with('.')
        || file_name.contains("..")
        || file_name.len() > MAX_REPORT_NAME_LEN
    {
        return Err(format!(
            "report file name '{file_name}' must be a plain name ending in .html, .xml or .json"
        ));
    }
    Ok(workspace_dir.join("reports").join(file_name))
}

/// Write a rendered report into the workspace `reports/` folder and return its full path.
#[tauri::command]
pub(crate) fn save_issue_report(
    state: tauri::State<'_, Arc<DesktopState>>,
    file_name: String,
    content: String,
) -> Result<String, String> {
    let path = report_path(&state.workspace_dir, &file_name)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    std::fs::write(&path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(path.display().to_string())
}

#[tauri::command]
pub(crate) fn list_session_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<SessionRule>, String> {
    session_rules::load_session_rules(&state.store)
}

/// Validate and store `rules` in order, replacing the workspace's session handling rules.
#[tauri::command]
pub(crate) fn save_session_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
    rules: Vec<SessionRule>,
) -> Result<Vec<SessionRule>, String> {
    session_rules::save_session_rules(&state.store, &rules)?;
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_stay_inside_the_workspace_reports_folder() {
        let root = Path::new("/ws");
        assert_eq!(
            report_path(root, "issues-2026-12-08.html"),
            Ok(PathBuf::from("/ws/reports/issues-2026-12-08.html"))
        );
        for bad in [
            "../escape.html",
            "a/b.html",
            "..html",
            ".hidden.json",
            "report.exe",
            "report",
            "",
            "C:\\x.html",
        ] {
            assert!(report_path(root, bad).is_err(), "{bad} was accepted");
        }
    }
}

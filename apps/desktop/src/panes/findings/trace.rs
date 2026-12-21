//! A finding's root cause: its stored PoC followed to the code that makes the bug, every step a
//! cited claim that is re-checked before it is shown.

use std::path::Path;
use std::sync::atomic::AtomicBool;

use domain::WorkspaceStore;
use domain::code_review::ConfinedRepo;

/// The depth the detail shows: the path in order, without the code.
const DEPTH: u8 = 2;

/// A traced root cause, ready to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootCauseTrace {
    pub poc_id: String,
    /// The walkthrough's lines: the title, then one per verified claim.
    pub lines: Vec<String>,
    /// Claims left out because their citation did not hold.
    pub dropped: usize,
}

/// Trace the root cause of `finding_id` from its newest stored PoC and the source folder `repo`,
/// and store it against the finding. A web PoC starts from the exchange the finding recorded.
pub(super) fn trace_finding(
    store: &WorkspaceStore,
    finding_id: &str,
    repo: &Path,
    now_ms: i64,
) -> Result<RootCauseTrace, String> {
    let poc = store
        .list_poc_artifacts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|p| p.finding_id.as_deref() == Some(finding_id))
        .ok_or_else(|| {
            "This finding has no stored PoC to trace; import one with `penta poc import --finding`."
                .to_string()
        })?;
    if poc.kind == "crash" {
        return Err(
            "A crash PoC is traced through the program that crashed, which only the CLI (`penta poc explain --binary`) and the agent's trace_root_cause tool take."
                .to_string(),
        );
    }
    let finding = store
        .list_findings()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|f| f.id == finding_id)
        .ok_or_else(|| format!("Finding '{finding_id}' not found."))?;
    let repo = ConfinedRepo::open(repo).map_err(|e| format!("The source folder: {e}"))?;
    let never = AtomicBool::new(false);
    let done = workflow::explain_poc(
        store,
        &repo,
        &workflow::ExplainRequest {
            poc_id: &poc.id,
            traffic_id: finding.traffic_id,
            binary: None,
            finding_id: Some(finding_id),
            rule: None,
            depth: DEPTH,
        },
        now_ms,
        &never,
    )
    .map_err(|e| e.to_string())?;
    Ok(RootCauseTrace {
        poc_id: poc.id,
        lines: done.walkthrough.lines.into_iter().map(|l| l.text).collect(),
        dropped: done.walkthrough.dropped,
    })
}

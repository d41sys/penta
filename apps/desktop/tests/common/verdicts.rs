//! Findings a person judged and a newer result disagrees on, for the script that answers them
//! and the layout lint that draws them.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{
    FindingRecord, FindingRetestInput, MachineResult, VerdictBy, VerdictSource, WorkspaceStore,
};

use crate::common::T0;

/// `F-conf`, confirmed by a person and since retested as fixed; `F-fixed`, marked fixed and
/// seen again by a scan; `F-plain` and `F-binary`, at an address in a file, which nobody judged.
pub fn seed_verdicts(folder: &Path) {
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let in_binary = format!("binary:firmware/httpd@0x4012a0#blake3={}", "a".repeat(64));
    for (id, title, severity, asset_id) in [
        (
            "F-conf",
            "IDOR on the invoice download route lets one tenant read another's invoices",
            "high",
            None,
        ),
        ("F-fixed", "Stored XSS in reviews", "medium", None),
        ("F-plain", "Missing security headers", "low", None),
        (
            "F-binary",
            "The length of a login name is not checked",
            "low",
            Some(in_binary),
        ),
    ] {
        store
            .upsert_finding(
                &FindingRecord {
                    id: id.into(),
                    title: title.into(),
                    severity: severity.into(),
                    vuln_class: "CWE-639".into(),
                    status: "candidate".into(),
                    asset_id,
                    traffic_id: None,
                    summary: "Seeded with a verdict history.".into(),
                    poc_script: None,
                    created_at_ms: T0,
                },
                VerdictSource::Scan,
            )
            .unwrap();
    }
    let judge = |id: &str, state: &str| {
        store
            .set_findings_triage_state(&[id.to_string()], state)
            .unwrap();
    };
    judge("F-conf", "confirmed");
    judge("F-fixed", "fixed");
    // The machine's results come after the person's verdicts, which are stamped now.
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    store
        .record_finding_retest_with_events(
            &FindingRetestInput {
                finding_id: "F-conf",
                timestamp_ms: now,
                verdict: "fixed",
                status_code: Some(403),
                summary: "HTTP 403: the invoice of another tenant is refused.",
                evidence_blob_hash: None,
                given_by: VerdictBy::Run,
            },
            None,
        )
        .unwrap();
    store
        .note_machine_result(
            "F-fixed",
            MachineResult::Found,
            VerdictSource::Scan,
            "Seen again by the active scan.",
            now,
        )
        .unwrap();
}

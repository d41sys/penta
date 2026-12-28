//! The proof levels of a workspace made before 0.1.0, after it is opened.
//!
//! `fixtures/pre-v0.1.0-workspace.sqlite3` was written by the code of commit 84277e2 (the last
//! before 0.1.0): its schema and its migration ledger are that release's, not today's.

use domain::{FindingEvidenceRecord, WorkspaceStore};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A private copy of the fixture, opened by today's code.
fn upgraded(
    name: &str,
) -> Result<(WorkspaceStore, std::path::PathBuf), Box<dyn std::error::Error>> {
    upgraded_after(name, "")
}

/// [`upgraded`], with `edit` run on the old database first.
fn upgraded_after(
    name: &str,
    edit: &str,
) -> Result<(WorkspaceStore, std::path::PathBuf), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "penta-proof-migration-{name}-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    std::fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/pre-v0.1.0-workspace.sqlite3"
        ),
        &path,
    )?;
    rusqlite::Connection::open(&path)?.execute_batch(edit)?;
    Ok((WorkspaceStore::open(&path)?, path))
}

/// The triage level and the evidence levels, oldest first, of `finding`.
fn levels(
    store: &WorkspaceStore,
    finding: &str,
) -> Result<(String, Vec<String>), Box<dyn std::error::Error>> {
    let triage = store
        .list_finding_triages()?
        .into_iter()
        .find(|t| t.finding_id == finding)
        .ok_or("no triage row")?
        .poe_level;
    let mut evidence: Vec<FindingEvidenceRecord> = store.list_finding_evidence(Some(finding))?;
    evidence.sort_by_key(|e| e.id);
    Ok((triage, evidence.into_iter().map(|e| e.poe_level).collect()))
}

fn levels_of(triage: &str, evidence: &[&str]) -> (String, Vec<String>) {
    (
        triage.to_string(),
        evidence.iter().map(ToString::to_string).collect(),
    )
}

#[test]
fn verified_records_keep_their_levels_and_what_penta_inflated_becomes_l1() -> TestResult {
    let (store, path) = upgraded("levels")?;
    assert_eq!(levels(&store, "F-L3")?, levels_of("L3", &["L2", "L3"]));
    assert_eq!(levels(&store, "F-L4")?, levels_of("L4", &["L4"]));
    // A level the operator chose stays.
    assert_eq!(levels(&store, "F-OPERATOR")?, levels_of("L2", &["L2"]));
    // A promoted passive alert, a dismissed proof and an agent's claim were never verified.
    assert_eq!(levels(&store, "F-PROMOTED")?, levels_of("L1", &["L1"]));
    assert_eq!(levels(&store, "F-DISMISSED")?, levels_of("L1", &[]));
    assert_eq!(levels(&store, "F-CLAIMED")?, levels_of("L1", &["L1"]));
    drop(store);

    // Opening it again changes nothing and finds no altered migration.
    let store = WorkspaceStore::open(&path)?;
    assert_eq!(levels(&store, "F-L3")?, levels_of("L3", &["L2", "L3"]));
    drop(store);
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn evidence_written_without_a_level_is_l1_and_the_rows_stay_usable() -> TestResult {
    let (store, path) = upgraded("default")?;
    drop(store);
    let conn = rusqlite::Connection::open(&path)?;
    conn.execute(
        "INSERT INTO finding_evidence (finding_id, traffic_id, created_at_ms) VALUES ('F-L3', 9, 4)",
        [],
    )?;
    let level: String = conn.query_row(
        "SELECT poe_level FROM finding_evidence WHERE traffic_id = 9",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(level, "L1");
    // Deleting a finding still takes its evidence with it.
    conn.execute("DELETE FROM findings WHERE id = 'F-L3'", [])?;
    let left: i64 = conn.query_row(
        "SELECT COUNT(*) FROM finding_evidence WHERE finding_id = 'F-L3'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(left, 0);
    drop(conn);
    std::fs::remove_file(path)?;
    Ok(())
}

/// Only what is still pending, at the level Penta gave it, is lowered.
#[test]
fn what_the_operator_triaged_or_leveled_is_not_lowered() -> TestResult {
    let (store, path) = upgraded_after(
        "triaged",
        "UPDATE finding_triage SET triage_status = 'confirmed' WHERE finding_id = 'F-PROMOTED';
         UPDATE finding_triage SET triage_status = 'fixed' WHERE finding_id = 'F-DISMISSED';",
    )?;
    assert_eq!(levels(&store, "F-PROMOTED")?, levels_of("L2", &["L2"]));
    assert_eq!(levels(&store, "F-DISMISSED")?, levels_of("L2", &[]));
    drop(store);
    std::fs::remove_file(path)?;

    let (store, path) = upgraded_after(
        "leveled",
        "UPDATE finding_triage SET poe_level = 'L3' WHERE finding_id = 'F-PROMOTED';",
    )?;
    assert_eq!(levels(&store, "F-PROMOTED")?, levels_of("L3", &["L2"]));
    drop(store);
    std::fs::remove_file(path)?;
    Ok(())
}

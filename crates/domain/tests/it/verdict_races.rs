//! The person's verdict under concurrent writers, and the size of its history.

use std::thread;

use domain::{FindingRecord, FindingTriageRecord, MachineResult, VerdictSource, WorkspaceStore};

fn finding(id: &str) -> FindingRecord {
    FindingRecord {
        id: id.into(),
        title: "Reflected XSS".into(),
        severity: "high".into(),
        vuln_class: "CWE-79".into(),
        status: "candidate".into(),
        asset_id: Some("origin:shop.test".into()),
        traffic_id: None,
        summary: "seen".into(),
        poc_script: None,
        created_at_ms: 1,
    }
}

#[test]
fn a_machine_writing_while_the_person_decides_never_undoes_the_decision()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("w.db");
    let person = WorkspaceStore::open(&db)?;
    let machine = WorkspaceStore::open(&db)?;
    for round in 0..20 {
        let id = format!("f-{round}");
        person.upsert_finding(&finding(&id), VerdictSource::Scan)?;
        thread::scope(|scope| {
            let scan = scope.spawn(|| {
                for _ in 0..5 {
                    let mut again = finding(&id);
                    again.status = "verified".into();
                    machine.upsert_finding(&again, VerdictSource::Scan)?;
                    machine.upsert_finding_triage(
                        &FindingTriageRecord {
                            finding_id: id.clone(),
                            fingerprint: id.clone(),
                            poe_level: "L3".into(),
                            triage_status: "confirmed".into(),
                            verification_note: "scan".into(),
                            updated_at_ms: 2,
                        },
                        VerdictSource::Scan,
                    )?;
                }
                Ok::<_, domain::StoreError>(())
            });
            person.set_findings_triage_state(std::slice::from_ref(&id), "false_positive")?;
            scan.join().map_err(|_| "the scan panicked")??;
            Ok::<_, Box<dyn std::error::Error>>(())
        })?;
        let stored = person.get_finding(&id)?.ok_or("gone")?;
        assert_eq!(stored.status, "false_positive", "round {round}");
        let triage = person
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == id)
            .ok_or("no triage")?;
        assert_eq!(triage.triage_status, "false_positive", "round {round}");
    }
    Ok(())
}

#[test]
fn a_result_that_repeats_moves_its_row_instead_of_adding_one()
-> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    store.upsert_finding(&finding("f-1"), VerdictSource::Scan)?;
    let ids = ["f-1".to_string()];
    store.set_findings_triage_state(&ids, "fixed")?;
    let see = |source, at| {
        store.note_machine_result("f-1", MachineResult::Found, source, "seen again", at)
    };
    for at in 10..15 {
        see(VerdictSource::Scan, at)?;
    }
    let rows = store.finding_verdicts("f-1")?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].at_ms, 14);
    // Another source is another row, and so is the same one after it.
    see(VerdictSource::Import, 15)?;
    see(VerdictSource::Scan, 16)?;
    assert_eq!(store.finding_verdicts("f-1")?.len(), 4);
    // A person's acts are all kept.
    store.set_findings_triage_state(&ids, "fixed")?;
    store.set_findings_triage_state(&ids, "fixed")?;
    assert_eq!(store.finding_verdicts("f-1")?.len(), 6);
    assert!(see(VerdictSource::Person, 17).is_err());
    Ok(())
}

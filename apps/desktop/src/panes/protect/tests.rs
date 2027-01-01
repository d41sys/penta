use super::*;
use domain::WorkspaceStore;

#[test]
fn a_corrupt_saved_list_can_be_discarded_and_saving_resumes() {
    let mut st = State::default();
    assert!(
        st.take_loaded_incidents(Ok(Some("{not json".into())))
            .is_err()
    );
    assert!(st.incidents_save_blocked().is_some());
    // Reading it again finds the same broken list.
    assert!(
        st.take_loaded_incidents(Ok(Some("{not json".into())))
            .is_err()
    );
    st.discard_saved_incidents();
    assert_eq!(st.incidents_save_blocked(), None);
}

#[test]
fn a_reload_after_a_failed_read_resumes_saving() {
    let mut st = State::default();
    assert!(
        st.take_loaded_incidents(Err("database is locked".into()))
            .is_err()
    );
    assert!(st.incidents_save_blocked().is_some());
    assert!(st.take_loaded_incidents(Ok(Some("[]".into()))).is_ok());
    assert_eq!(st.incidents_save_blocked(), None);
}

#[test]
fn saves_finishing_out_of_order_keep_the_newest_incidents() -> Result<(), String> {
    let store = WorkspaceStore::open_in_memory().map_err(|e| e.to_string())?;
    let written = Mutex::new(0);
    let save = |seq: u64, raw: &str| {
        write_if_newer(&written, seq, || {
            store
                .set_kv(BLUE_INCIDENTS_KV, raw, 1)
                .map_err(|e| e.to_string())
        })
    };
    // Edit 2 lands first, then the save of edit 1 finishes late.
    save(2, "[\"second\"]")?;
    save(1, "[\"first\"]")?;
    let kept = store.get_kv(BLUE_INCIDENTS_KV).map_err(|e| e.to_string())?;
    assert_eq!(kept.as_deref(), Some("[\"second\"]"));
    Ok(())
}

#[test]
fn computes_posture_score_and_parses_blue_incidents_json() -> Result<(), Box<dyn std::error::Error>>
{
    let checks = default_posture_checklist();
    let summary = compute_posture_score(&checks);
    assert_eq!(summary.total, checks.len());
    assert!(summary.score_pct > 0 && summary.score_pct <= 100);

    let raw = r#"{
        "incidents": [
            {
                "id": "0123456789abcdef01234567",
                "rule_id": "CRED_EXFIL_01",
                "event_seq": 42,
                "severity": "critical",
                "analysis_state": "complete"
            }
        ]
    }"#;
    let parsed = parse_blue_incidents_json(raw)?;
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].severity, "Critical");
    assert!(parsed[0].title.contains("CRED_EXFIL_01"));
    Ok(())
}

#[test]
fn triages_sample_elf_generates_yara_and_persists_to_store()
-> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let elf = build_sample_elf_bytes();
    let report = triage_binary(&elf)?;
    assert_eq!(report.format, BinaryFormat::Elf);
    assert!(report.has_llm_injection);
    assert!(
        !report.xor_hits.is_empty(),
        "expected XOR-decoded http:// indicator"
    );

    let yara = build_auto_yara_rule("penta_sample_test", &report)?;
    assert!(yara.contains("rule penta_sample_test"));
    assert!(yara.contains(&report.sha256));

    let saved = store.save_binary_triage_report("sample_beacon.elf", &report, Some(&yara))?;
    assert_eq!(saved.file_name, "sample_beacon.elf");
    let list = store.list_binary_triage_reports(10)?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].sha256, report.sha256);
    assert_eq!(list[0].parse_report()?.format, BinaryFormat::Elf);
    Ok(())
}

#[test]
#[allow(clippy::expect_used)]
fn redacting_pasted_text_masks_an_opaque_credential_header() {
    let mut app = App::new(tempfile::tempdir().expect("dir").path(), true);
    app.protect.scan_input = "Authorization: Bearer opaquecredentialvalue".to_string();
    secrets::redact_for_export(&mut app);
    assert_eq!(
        app.protect.redacted_output.as_deref(),
        Some("Authorization: Bearer [REDACTED]")
    );
}

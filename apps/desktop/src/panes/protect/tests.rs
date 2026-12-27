use super::*;
use domain::WorkspaceStore;

#[allow(clippy::expect_used)]
fn app() -> App {
    App::new(tempfile::tempdir().expect("dir").path(), true)
}

#[test]
fn honeytoken_values_are_masked_and_kinds_read_as_words() {
    let value = "AKIAEXAMPLE1234567890";
    let shown = masked(value);
    assert!(!shown.contains('A') && !shown.contains('1'));
    assert_eq!(shown.chars().count(), 16);
    assert_eq!(masked("ab").chars().count(), 8);
    let app = app();
    assert_eq!(
        honeytoken_kind_label(&app, honeytoken_kind_str(HoneytokenKind::AwsStyleKey)),
        "AWS-shaped key"
    );
    assert_eq!(honeytoken_kind_label(&app, "custom_kind"), "custom kind");
}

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
fn yara_rule_names_stay_within_sixty_characters() {
    let long_digits = "1".repeat(80);
    let name = sanitize_yara_rule_name(&long_digits);
    assert!(name.starts_with("rule_1"));
    assert_eq!(name.len(), 60);
}

#[test]
fn capped_lists_say_how_many_they_leave_out() {
    let app = app();
    assert_eq!(shown_count(&app, 300, MAX_RE_STRINGS), "120 of 300 shown");
    assert_eq!(shown_count(&app, 8, MAX_RE_STRINGS), "8 shown");
}

#[test]
fn scans_and_redacts_secrets_and_pii_cleanly() {
    let scanner = SecretScanner::new();
    let hits = scanner.scan_text(
        DEFAULT_SCAN_INPUT,
        ScanSurface::ReportExport,
        "test.env",
        None,
        None,
    );
    assert!(
        !hits.is_empty(),
        "expected SecretScanner to flag DB URI / GitHub token"
    );
    assert!(hits.iter().all(|h| !h.fingerprint_blake3.is_empty()));

    let (redacted, count) = scanner.redact_safe(DEFAULT_SCAN_INPUT);
    assert!(count >= 1);
    assert!(!redacted.contains("Sup3rS3cretPass!"));
}

#[test]
fn mints_and_persists_honeytokens_in_workspace_store() -> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let mut reg = HoneytokenRegistry::new();
    let minted = reg.mint(
        "unit-canary",
        HoneytokenKind::OastCallbackUrl,
        "staging/.env",
        Some("http://127.0.0.1:49999"),
    );
    assert!(minted.decoy_value.contains("canary-"));

    let row = HoneytokenRow {
        id: minted.id.clone(),
        label: minted.label.clone(),
        kind: honeytoken_kind_str(minted.kind).to_string(),
        decoy_value: minted.decoy_value.clone(),
        placement: minted.placement.clone(),
        created_at_ms: 1_700_000_000_000,
        trigger_count: 0,
    };
    store.upsert_honeytoken_row(&row)?;
    let rows = store.list_honeytoken_rows()?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].decoy_value, minted.decoy_value);
    assert_eq!(rows[0].placement, "staging/.env");
    Ok(())
}

#[test]
fn looks_up_living_remediation_for_all_quick_classes() {
    for (slug, _) in REMEDIATION_CHIPS {
        let rem = lookup_living_remediation(slug);
        assert!(!rem.remediation.is_empty(), "empty remediation for {slug}");
        assert!(
            !rem.verification_step.is_empty(),
            "empty verification for {slug}"
        );
        assert!(!rem.standard_refs.is_empty());
    }
    assert_eq!(lookup_living_remediation("idor").vuln_class, "CWE-639");
    assert_eq!(lookup_living_remediation("sqli").vuln_class, "CWE-89");
    assert_eq!(lookup_living_remediation("xss").vuln_class, "CWE-79");
    assert_eq!(lookup_living_remediation("ssrf").vuln_class, "CWE-918");
    assert_eq!(lookup_living_remediation("jwt").vuln_class, "CWE-347");
    assert_eq!(
        lookup_living_remediation("path_traversal").vuln_class,
        "CWE-22"
    );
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

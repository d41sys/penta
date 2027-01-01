//! What a verdict does not take with it: another flaw's proof, a live finding's reports, a proof
//! seen earlier, and a retest that was not applied.

use std::time::{SystemTime, UNIX_EPOCH};

use domain::{
    BlobStore, FindingLane, FindingRecord, FindingRetestInput, FindingTriageRecord, ImageError,
    ImageSanitizer, MachineResult, MaskRect, ProvenFinding, Sanitized, Screenshots, VerdictAnswer,
    VerdictBy, VerdictSource, WorkspaceStore, export_executive_report_html, export_findings_json,
    export_findings_markdown, export_findings_sarif_value, export_workspace_attestation,
    export_workspace_pdf,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct NoImages;

impl ImageSanitizer for NoImages {
    fn sanitize(&self, _: &[u8], _: &[MaskRect]) -> Result<Sanitized, ImageError> {
        Err(ImageError::new("no screenshot expected"))
    }
}

const FP: &str = "fp-search";
const VECTOR: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N";

fn finding(id: &str, status: &str, poc: &str, created_at_ms: i64) -> FindingRecord {
    FindingRecord {
        id: id.into(),
        title: format!("SQL injection {poc}"),
        severity: "high".into(),
        vuln_class: "CWE-89".into(),
        status: status.into(),
        asset_id: Some("endpoint:/search".into()),
        traffic_id: None,
        summary: "seen".into(),
        poc_script: Some(poc.into()),
        created_at_ms,
    }
}

fn prove(
    store: &WorkspaceStore,
    finding: &FindingRecord,
    lane: FindingLane,
) -> Result<String, domain::StoreError> {
    store
        .record_proven_finding(&ProvenFinding {
            finding,
            cvss4_vector: Some(VECTOR),
            lane,
            triage: &FindingTriageRecord {
                finding_id: finding.id.clone(),
                fingerprint: FP.into(),
                poe_level: "L3".into(),
                triage_status: "pending".into(),
                verification_note: "proof".into(),
                updated_at_ms: finding.created_at_ms,
            },
            evidence: &[],
            replay: None,
            retest_check: Some(finding.poc_script.as_deref().unwrap_or_default()),
        })
        .map(|write| write.finding_id)
}

fn reported(id: &str) -> Result<WorkspaceStore, domain::StoreError> {
    let store = WorkspaceStore::open_in_memory()?;
    store.upsert_finding_dedup_with_fingerprint(
        &finding(id, "candidate", "name", 1),
        FP,
        VerdictSource::Scan,
    )?;
    Ok(store)
}

#[test]
fn a_proof_of_another_flaw_on_the_same_endpoint_makes_its_own_finding() -> TestResult {
    let store = reported("F")?;
    store.set_findings_triage_state(&["F".to_string()], "confirmed")?;
    let other = finding("G", "verified", "id", 2);
    assert_eq!(prove(&store, &other, FindingLane::Exploited)?, "G");
    assert_eq!(
        store.get_finding("G")?.map(|f| f.title),
        Some("SQL injection id".to_string())
    );
    assert_eq!(store.finding_retest_check("F")?, None, "F keeps its test");
    // The same proof under a new id is still the judged finding's.
    let same = finding("H", "verified", "name", 3);
    assert_eq!(prove(&store, &same, FindingLane::Exploited)?, "F");
    Ok(())
}

#[test]
fn a_judged_copy_of_a_failed_proof_does_not_take_the_live_findings_reports() -> TestResult {
    let store = reported("F")?;
    let copy = finding("F-dismissed-2", "dismissed", "name", 2);
    prove(&store, &copy, FindingLane::Refuted)?;
    store.set_findings_triage_state(&["F-dismissed-2".to_string()], "false_positive")?;
    assert_eq!(store.find_finding_by_fingerprint(FP)?.as_deref(), Some("F"));
    let (id, merged) = store.upsert_finding_dedup_with_fingerprint(
        &finding("F-again", "candidate", "name", 3),
        FP,
        VerdictSource::Scan,
    )?;
    assert_eq!((id.as_str(), merged), ("F", true));
    Ok(())
}

#[test]
fn the_new_result_used_is_the_strongest_one_nobody_answered() -> TestResult {
    let store = reported("F")?;
    store.set_findings_triage_state(&["F".to_string()], "fixed")?;
    store.note_machine_result("F", MachineResult::Shown, VerdictSource::Retest, "back", 2)?;
    store.note_machine_result("F", MachineResult::Found, VerdictSource::Scan, "seen", 3)?;
    // The result asked about is the one the answer applies.
    let asked = store
        .verdict_standings()?
        .remove("F")
        .and_then(|s| s.disagrees);
    assert_eq!(asked.and_then(|row| row.result), Some(MachineResult::Shown));
    assert!(store.answer_new_result("F", VerdictAnswer::UseNew)?);
    assert_eq!(
        store.get_finding("F")?.map(|f| f.status),
        Some("verified".to_string())
    );
    assert_eq!(
        store.list_finding_lifecycles()?[0].lane,
        FindingLane::Exploited
    );
    Ok(())
}

/// The reports that list retests as text, the PDF's words joined by single spaces.
fn listings(
    store: &WorkspaceStore,
) -> Result<[(&'static str, String); 4], Box<dyn std::error::Error>> {
    let items = store.enriched_findings()?;
    let unmasked = |text: &str| text.to_string();
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let screenshots = Screenshots {
        blobs: &blobs,
        sanitizer: &NoImages,
    };
    let pdf = export_workspace_pdf(store, "lab", &unmasked, 0, screenshots)?;
    let drawn = pdf_extract::extract_text_from_mem(pdf.content.pdf().as_bytes())?;
    let attestation = export_workspace_attestation(store, "lab", &[], &unmasked, 0)?;
    Ok([
        ("Markdown", export_findings_markdown(&items)),
        (
            "HTML",
            export_executive_report_html("lab", &items, &[], &[]),
        ),
        (
            "PDF",
            drawn.split_whitespace().collect::<Vec<_>>().join(" "),
        ),
        ("attestation", attestation.content),
    ])
}

#[test]
fn a_run_that_agrees_with_the_person_is_fresh_proof() -> TestResult {
    let store = reported("F")?;
    store.set_findings_triage_state(&["F".to_string()], "confirmed")?;
    let now_ms = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    store.record_finding_retest_with_events(
        &FindingRetestInput {
            finding_id: "F",
            timestamp_ms: now_ms,
            verdict: "still_vulnerable",
            status_code: Some(200),
            summary: "still there",
            evidence_blob_hash: None,
            given_by: VerdictBy::Run,
        },
        None,
    )?;
    let items = store.enriched_findings()?;
    let json = export_findings_json(&items);
    let sarif = export_findings_sarif_value(&items).to_string();
    for (format, text) in listings(&store)?
        .into_iter()
        .chain([("JSON", json.clone()), ("SARIF", sarif)])
    {
        assert!(!text.contains("not applied"), "{format}: {text}");
    }
    let json: serde_json::Value = serde_json::from_str(&json)?;
    assert_eq!(json["findings"][0]["staleness"]["status"], "fresh");
    Ok(())
}

#[test]
fn a_retest_that_was_not_applied_is_no_proof_and_every_list_says_so() -> TestResult {
    let store = reported("F")?;
    store.set_findings_triage_state(&["F".to_string()], "false_positive")?;
    store.record_finding_retest_with_events(
        &FindingRetestInput {
            finding_id: "F",
            timestamp_ms: 5,
            verdict: "still_vulnerable",
            status_code: Some(200),
            summary: "still there",
            evidence_blob_hash: None,
            given_by: VerdictBy::Run,
        },
        None,
    )?;
    let items = store.enriched_findings()?;
    let json: serde_json::Value = serde_json::from_str(&export_findings_json(&items))?;
    assert_eq!(json["findings"][0]["staleness"]["status"], "unverified");
    assert_eq!(json["findings"][0]["retests"][0]["outcome"], "not applied");
    let sarif = export_findings_sarif_value(&items);
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["properties"]["staleness"], "unverified");
    assert_eq!(result["properties"]["retests"][0]["outcome"], "not applied");
    assert!(result["codeFlows"].to_string().contains("not applied"));
    for (format, text) in listings(&store)? {
        // A false positive is only named in the HTML report, without its retests.
        if format != "HTML" {
            assert!(text.contains("not applied"), "{format}: {text}");
        }
    }
    // A finding the HTML report lists with its retests says it there too.
    store.set_findings_triage_state(&["F".to_string()], "confirmed")?;
    let html = export_executive_report_html("lab", &store.enriched_findings()?, &[], &[]);
    assert!(html.contains(", not applied @"), "{html}");
    Ok(())
}

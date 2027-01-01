//! Findings pane tests: its pure logic, and the exploitation queue's moves on a real store.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use proptest::prelude::*;

use domain::{
    FindingEvidenceRecord, FindingRecord, FindingTriageRecord, HeaderList, PassiveAlertRecord,
    TrafficRecord, WorkspaceStore,
};

use super::edit::{Draft, settle_save};
use super::host::SaveOutcome;
use super::model::{
    ExportFormat, QueueMove, RedactedExport, ReportContent, extract_request_from_poc,
    filter_issues, promote_passive_alert_in_store, queue_moves, queue_rows, render_redacted_export,
    validate_coverage_entry, validated_report_path,
};
use super::sla::sla_from_fields;
use super::*;

#[test]
fn a_save_whose_triage_failed_keeps_the_form_on_the_stored_finding() {
    let draft = Draft {
        title: "IDOR on invoices".to_string(),
        ..Draft::default()
    };
    let rec = issue("F-manual-1", "IDOR on invoices", "high", "pending").finding;

    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    let app = crate::App::new(&dir, true);
    let (kept, selected, tone, words) = settle_save(
        &app,
        Some(draft.clone()),
        Ok(SaveOutcome::TriageNotSaved(
            rec.clone(),
            "disk full".to_string(),
        )),
    );
    // Saving again must update F-manual-1, not insert a second copy.
    assert_eq!(kept.and_then(|d| d.id), Some("F-manual-1".to_string()));
    assert_eq!(selected.as_deref(), Some("F-manual-1"));
    assert_eq!(tone, Tone::Warning);
    assert!(words.contains("not its status") && words.contains("disk full"));

    let (closed, _, tone, _) = settle_save(&app, Some(draft.clone()), Ok(SaveOutcome::Saved(rec)));
    assert!(closed.is_none());
    assert_eq!(tone, Tone::Success);

    let (unchanged, selected, tone, _) =
        settle_save(&app, Some(draft.clone()), Err("locked".into()));
    assert_eq!(unchanged, Some(draft));
    assert!(selected.is_none());
    assert_eq!(tone, Tone::Danger);
}

fn english() -> weft::Strings {
    crate::i18n::catalogs().unwrap().strings_for(&["en"])
}

pub(super) fn issue(id: &str, title: &str, severity: &str, state: &str) -> IssueRow {
    IssueRow {
        screenshots: Vec::new(),
        finding: FindingRecord {
            id: id.to_string(),
            title: title.to_string(),
            severity: severity.to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "candidate".to_string(),
            asset_id: Some("origin:127.0.0.1:3000".to_string()),
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: 1,
        },
        triage_state: state.to_string(),
        poe_level: "L0".to_string(),
        verification_note: String::new(),
        fingerprint: String::new(),
        host: None,
        path: None,
        evidence: Vec::new(),
        retests: Vec::new(),
        cvss_score: None,
        cvss_vector: None,
        updated_ms: 1,
        lane: FindingLane::Candidate,
        closed_at_ms: None,
        reopened_at_ms: None,
        verdicts: Vec::new(),
        new_result: None,
    }
}

pub(super) fn lane_issue(
    id: &str,
    severity: &str,
    vuln_class: &str,
    lane: FindingLane,
) -> IssueRow {
    let mut row = issue(id, id, severity, "pending");
    row.finding.vuln_class = vuln_class.to_string();
    row.lane = lane;
    row
}

#[test]
fn filter_issues_hides_lanes_turned_off() {
    let issues = vec![
        lane_issue("f-c", "high", "CWE-79", FindingLane::Candidate),
        lane_issue("f-e", "high", "CWE-79", FindingLane::Exploited),
        lane_issue("f-r", "high", "CWE-79", FindingLane::Refuted),
    ];
    let all = [true; 5];
    let only_exploited = [false, true, false];
    let ids: Vec<&str> = filter_issues(&issues, &all, &all, &only_exploited, "")
        .iter()
        .map(|&at| issues[at].finding.id.as_str())
        .collect();
    assert_eq!(ids, ["f-e"]);
}

#[test]
fn the_queue_lists_what_triage_has_not_closed_most_severe_first_in_every_state() {
    let mut fixed = lane_issue("f-fixed", "critical", "CWE-89", FindingLane::Candidate);
    fixed.triage_state = "fixed".to_string();
    let mut dismissed = lane_issue("f-dismissed", "critical", "CWE-89", FindingLane::Refuted);
    dismissed.triage_state = "false_positive".to_string();
    let issues = vec![
        lane_issue("f-xss-low", "low", "CWE-79", FindingLane::Candidate),
        lane_issue("f-idor", "medium", "CWE-639", FindingLane::Candidate),
        lane_issue("f-xss-crit", "critical", "CWE-79", FindingLane::Candidate),
        lane_issue("f-proven", "high", "CWE-89", FindingLane::Exploited),
        lane_issue("f-refuted", "high", "CWE-89", FindingLane::Refuted),
        fixed,
        dismissed,
    ];
    let ids = |lane| -> Vec<&str> {
        queue_rows(&issues, lane, None)
            .iter()
            .map(|&at| issues[at].finding.id.as_str())
            .collect()
    };
    assert_eq!(
        ids(None),
        ["f-xss-crit", "f-proven", "f-refuted", "f-idor", "f-xss-low"]
    );
    assert_eq!(
        ids(Some(FindingLane::Candidate)),
        ["f-xss-crit", "f-idor", "f-xss-low"]
    );
    assert_eq!(ids(Some(FindingLane::Exploited)), ["f-proven"]);
    assert_eq!(ids(Some(FindingLane::Refuted)), ["f-refuted"]);
}

#[test]
fn a_lane_offers_only_the_moves_that_change_it() {
    for lane in FindingLane::ALL {
        for mv in queue_moves(lane) {
            assert_ne!(mv.lane(), lane, "{lane:?} offers {mv:?}, which stays put");
        }
    }
    assert_eq!(
        queue_moves(FindingLane::Candidate),
        [QueueMove::MarkExploited, QueueMove::MarkNotExploitable]
    );
    assert_eq!(queue_moves(FindingLane::Exploited), [QueueMove::Reopen]);
    assert_eq!(queue_moves(FindingLane::Refuted), [QueueMove::Reopen]);
}

#[test]
fn sla_due_dates_overdue_and_mttr_come_from_real_times() {
    let sla = SlaPolicy::default();
    let mut open = issue("f-open", "Open high", "high", "pending");
    open.finding.created_at_ms = 0;
    assert_eq!(open.due_ms(&sla), Some(30 * DAY_MS));
    assert!(!open.is_overdue(&sla, 30 * DAY_MS));
    assert!(open.is_overdue(&sla, 30 * DAY_MS + 1));
    assert_eq!(
        due_words(&english(), &open, &sla, 33 * DAY_MS).as_deref(),
        Some("Overdue by 3 days")
    );

    let mut refuted = open.clone();
    refuted.lane = FindingLane::Refuted;
    assert_eq!(refuted.due_ms(&sla), None, "refuted findings are not due");

    let mut fixed_a = issue("f-a", "a", "high", "fixed");
    fixed_a.finding.created_at_ms = 0;
    fixed_a.closed_at_ms = Some(2 * DAY_MS);
    let mut fixed_b = issue("f-b", "b", "high", "fixed");
    fixed_b.finding.created_at_ms = DAY_MS;
    fixed_b.closed_at_ms = Some(5 * DAY_MS);
    // Closed with no time on record: left out of MTTR rather than guessed.
    let untimed = issue("f-c", "c", "high", "fixed");
    assert_eq!(fixed_a.due_ms(&sla), None);
    let mttr = mttr_by_severity(&[open, fixed_a, fixed_b, untimed]);
    assert_eq!(
        mttr[1],
        Some(Mttr {
            mean_ms: 3 * DAY_MS,
            fixed: 2
        })
    );
    assert_eq!(mttr_days(&english(), mttr[1].unwrap()), "3.0 days");
    assert_eq!(mttr[0], None);
}

#[test]
fn weekly_trend_counts_opened_and_closed_per_monday_week() {
    // 2024-01-01 was a Monday.
    let monday = 1_704_067_200_000;
    let mut a = issue("f-a", "a", "high", "fixed");
    a.finding.created_at_ms = monday + DAY_MS;
    a.closed_at_ms = Some(monday + 8 * DAY_MS);
    let mut b = issue("f-b", "b", "low", "pending");
    b.finding.created_at_ms = monday + 9 * DAY_MS;
    let mut old = issue("f-old", "old", "low", "pending");
    old.finding.created_at_ms = monday - 30 * DAY_MS;
    let weeks = weekly_trend(&[a, b, old], monday + 10 * DAY_MS, 2);
    assert_eq!(
        weeks,
        [
            WeekCount {
                start_ms: monday,
                opened: 1,
                closed: 0
            },
            WeekCount {
                start_ms: monday + 7 * DAY_MS,
                opened: 1,
                closed: 1
            },
        ]
    );
}

#[test]
fn sla_fields_parse_to_a_policy_or_name_the_bad_severity() {
    let fields = ["3", "14", "60", "120", "365"].map(String::from);
    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    let app = crate::App::new(&dir, true);
    let p = sla_from_fields(&app, SlaPolicy::default(), &fields).unwrap();
    assert_eq!((p.critical_days, p.high_days, p.info_days), (3, 14, 365));
    assert_eq!(p.kev_days, SlaPolicy::default().kev_days);
    let bad = ["3", "soon", "60", "120", "365"].map(String::from);
    assert!(
        sla_from_fields(&app, SlaPolicy::default(), &bad)
            .unwrap_err()
            .starts_with("High")
    );
    let zero = ["0", "14", "60", "120", "365"].map(String::from);
    assert!(sla_from_fields(&app, SlaPolicy::default(), &zero).is_err());
}

#[test]
fn a_finding_recorded_from_a_message_carries_its_url_host_and_exchange() {
    let msg = Message {
        method: "POST".to_string(),
        url: "https://shop.example/api/cart".to_string(),
        host: "shop.example".to_string(),
        record: Some(42),
        source: "History".to_string(),
        ..Message::default()
    };
    let draft = Draft::from_message(&msg);
    assert_eq!(draft.host, "origin:shop.example");
    assert!(
        draft
            .summary
            .starts_with("POST https://shop.example/api/cart")
    );
    assert!(draft.summary.contains("exchange #42"));
    let rec = draft.record(None, "F-new".to_string(), 7);
    assert_eq!(rec.traffic_id, Some(42));
    assert_eq!(rec.status, "candidate");

    let store = WorkspaceStore::open_in_memory().unwrap();
    store
        .upsert_finding(&rec, domain::VerdictSource::Scan)
        .unwrap();
    let rows = load_issue_rows(&store).unwrap();
    assert_eq!(rows[0].lane, FindingLane::Candidate);
}

#[test]
fn a_fixed_retest_closes_the_finding_and_a_still_vulnerable_one_proves_it() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let mut rec = issue("F-rt", "Retested", "high", "pending").finding;
    rec.created_at_ms = 10;
    store
        .upsert_finding(&rec, domain::VerdictSource::Scan)
        .unwrap();
    store
        .record_finding_retest(
            "F-rt",
            20,
            "still_vulnerable",
            Some(200),
            "Still open",
            Some("abc"),
        )
        .unwrap();
    let row = load_issue_rows(&store).unwrap().remove(0);
    assert_eq!(row.lane, FindingLane::Exploited);
    assert!(row.is_open());
    store
        .record_finding_retest("F-rt", 30, "fixed", Some(403), "Now denied", Some("def"))
        .unwrap();
    let row = load_issue_rows(&store).unwrap().remove(0);
    assert!(!row.is_open(), "a fixed verdict closes the finding");
    assert_eq!(row.closed_at_ms, Some(30));
    let hashes: Vec<_> = row
        .retests
        .iter()
        .map(|r| r.evidence_blob_hash.as_deref())
        .collect();
    assert_eq!(hashes.len(), 2);
    assert!(hashes.contains(&Some("abc")) && hashes.contains(&Some("def")));
}

#[test]
fn filter_issues_keeps_only_ticked_severities_and_states_matching_the_search() {
    let issues = vec![
        issue("f-1", "IDOR on invoices", "high", "confirmed"),
        issue("f-2", "Missing headers", "info", "pending"),
        issue("f-3", "Reflected XSS", "weird-level", "fixed"),
    ];
    let all = [true; 5];
    let lanes = [true; 3];
    let ids = |rows: Vec<usize>| -> Vec<String> {
        rows.iter()
            .map(|&at| issues[at].finding.id.clone())
            .collect()
    };
    assert_eq!(ids(filter_issues(&issues, &all, &all, &lanes, "")).len(), 3);
    // Off-scale severities count as info.
    let no_info = [true, true, true, true, false];
    assert_eq!(
        ids(filter_issues(&issues, &no_info, &all, &lanes, "")),
        ["f-1"]
    );
    let only_fixed = [false, false, false, true, false];
    assert_eq!(
        ids(filter_issues(&issues, &all, &only_fixed, &lanes, "")),
        ["f-3"]
    );
    assert_eq!(
        ids(filter_issues(&issues, &all, &all, &lanes, "invoice")),
        ["f-1"]
    );
    assert_eq!(
        ids(filter_issues(&issues, &all, &all, &lanes, "127.0.0.1")).len(),
        3
    );
    assert!(filter_issues(&issues, &all, &all, &lanes, "zz-none").is_empty());
}

/// A blob store for workspaces with no screenshot.
fn no_blobs() -> domain::BlobStore {
    domain::BlobStore::open(std::env::temp_dir().join("penta-findings-no-blobs")).unwrap()
}

fn rendered(format: ExportFormat, content: &str) -> Result<RedactedExport, String> {
    Ok(RedactedExport {
        format,
        content: ReportContent::Text(content.to_string()),
        secrets_redacted: 0,
        findings_count: 0,
    })
}

#[test]
fn a_superseded_render_of_the_same_format_is_not_shown() {
    let mut s = State::default();
    let first = s.begin_export(ExportFormat::Html, 0);
    s.begin_export(ExportFormat::Markdown, 0);
    s.begin_export(ExportFormat::Html, 0);
    s.finish_export(first, rendered(ExportFormat::Html, "old"))
        .unwrap();
    assert!(s.export_busy, "the third render is still running");
    assert!(s.current_export().is_none());
}

#[test]
fn changing_format_leaves_nothing_to_save_until_its_render_lands() {
    let mut s = State::default();
    let html = s.begin_export(ExportFormat::Html, 0);
    s.finish_export(html, rendered(ExportFormat::Html, "<h1>"))
        .unwrap();
    let md = s.begin_export(ExportFormat::Markdown, 0);
    assert!(s.current_export().is_none(), "pending Markdown render");
    assert!(s.finish_export(md, Err("boom".into())).is_err());
    assert!(s.current_export().is_none(), "failed Markdown render");
    assert!(s.export_filename.ends_with(".md"));
}

#[test]
fn findings_enrichment_joins_triage_evidence_retests_and_location() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let tid = store
        .record_traffic(&TrafficRecord {
            id: 0,
            timestamp_ms: 1000,
            method: "GET".into(),
            host: "127.0.0.1:3000".into(),
            path: "/api/invoices/102".into(),
            status_code: 200,
            ..TrafficRecord::default()
        })
        .unwrap();

    let finding = FindingRecord {
        id: "F-IDOR-1".into(),
        title: "IDOR on /api/invoices/{id}".into(),
        severity: "high".into(),
        vuln_class: "CWE-639".into(),
        status: "verified".into(),
        asset_id: Some("origin:127.0.0.1:3000".into()),
        traffic_id: Some(tid),
        summary: "Cross-tenant invoice read.".into(),
        poc_script: Some("curl -s http://127.0.0.1:3000/api/invoices/102".into()),
        created_at_ms: 1001,
    };
    store
        .upsert_finding(&finding, domain::VerdictSource::Scan)
        .unwrap();
    store
        .upsert_finding_triage(
            &FindingTriageRecord {
                finding_id: "F-IDOR-1".into(),
                fingerprint: "fp-custom-123".into(),
                poe_level: "L3".into(),
                triage_status: "confirmed".into(),
                verification_note: "Replayed with UserA token".into(),
                updated_at_ms: 1002,
            },
            domain::VerdictSource::Scan,
        )
        .unwrap();
    store
        .bind_finding_evidence(&FindingEvidenceRecord {
            id: 0,
            finding_id: "F-IDOR-1".into(),
            traffic_id: tid,
            poe_level: "L3".into(),
            note: "Invoice response".into(),
            created_at_ms: 1003,
        })
        .unwrap();
    store
        .record_finding_retest(
            "F-IDOR-1",
            1004,
            "still_vulnerable",
            Some(200),
            "Still 200 OK",
            None,
        )
        .unwrap();

    let rows = load_issue_rows(&store).unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.triage_state, "confirmed");
    assert_eq!(row.poe_level, "L3");
    assert_eq!(row.fingerprint, "fp-custom-123");
    assert_eq!(row.location_label(), "127.0.0.1:3000/api/invoices/102");
    assert_eq!(row.evidence.len(), 1);
    assert_eq!(row.retests.len(), 1);
    assert_eq!(row.cvss_score, None, "no stored metrics, no invented score");
    assert_eq!(
        extract_request_from_poc(row.finding.poc_script.as_deref().unwrap()),
        Some((
            "GET".to_string(),
            "http://127.0.0.1:3000/api/invoices/102".to_string()
        ))
    );
}

#[test]
fn issues_list_most_severe_first() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    for (id, sev, at) in [
        ("F-low", "low", 1),
        ("F-odd", "Unknown", 2),
        ("F-crit", "CRITICAL", 3),
        ("F-med", "medium", 4),
        ("F-high", "high", 5),
    ] {
        store
            .upsert_finding(
                &FindingRecord {
                    id: id.into(),
                    title: id.into(),
                    severity: sev.into(),
                    vuln_class: "CWE-1".into(),
                    status: "candidate".into(),
                    asset_id: None,
                    traffic_id: None,
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: at,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
    }
    let ids: Vec<String> = load_issue_rows(&store)
        .unwrap()
        .into_iter()
        .map(|r| r.finding.id)
        .collect();
    assert_eq!(ids, ["F-crit", "F-high", "F-med", "F-low", "F-odd"]);
}

#[test]
fn redacted_export_scrubs_secrets_across_all_formats() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let leaked_token = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
    store
        .upsert_finding(
            &FindingRecord {
                id: "F-SEC-1".into(),
                title: "Exposed GitHub Token".into(),
                severity: "critical".into(),
                vuln_class: "CWE-798".into(),
                status: "verified".into(),
                asset_id: Some("origin:api.example.test".into()),
                traffic_id: None,
                summary: format!("Response body leaked token {leaked_token} in JSON."),
                poc_script: Some(format!(
                    "curl -H 'Authorization: Bearer {leaked_token}' https://api.example.test/me"
                )),
                created_at_ms: 2000,
            },
            domain::VerdictSource::Scan,
        )
        .unwrap();

    for fmt in ExportFormat::ALL {
        let scope = ["api.example.test".to_string()];
        let exported = render_redacted_export(&store, &no_blobs(), "demo-ws", &scope, fmt).unwrap();
        assert_eq!(exported.findings_count, 1);
        let shown = match fmt {
            ExportFormat::Pdf => drawn(&exported.content),
            _ => exported.content.to_string(),
        };
        assert!(
            !shown.contains(&leaked_token),
            "format {:?} failed to redact secret",
            fmt
        );
        assert!(
            exported.secrets_redacted > 0,
            "format {:?} should report redacted secret count > 0",
            fmt
        );
    }

    let pdf =
        render_redacted_export(&store, &no_blobs(), "demo-ws", &[], ExportFormat::Pdf).unwrap();
    assert!(
        pdf.content.starts_with("%PDF-1.") && drawn(&pdf.content).contains("ExposedGitHubToken")
    );
    // The preview and Copy give the text drawn, not glyph codes.
    assert!(pdf.content.readable().contains("Exposed GitHub Token"));
    // The redacted PDF passes the save gate; the same layout with the secret is refused.
    let pdf_path = Path::new("/tmp/ws/reports/r.pdf");
    assert!(host::report_content_to_write(pdf_path, &pdf.content).is_ok());
    let unmasked = domain::export_workspace_pdf(
        &store,
        "demo-ws",
        &|t: &str| t.to_string(),
        0,
        domain::Screenshots {
            blobs: &no_blobs(),
            sanitizer: &protect::screenshot::ScreenshotSanitizer,
        },
    )
    .unwrap();
    let unmasked = ReportContent::Pdf(unmasked.content);
    assert!(host::report_content_to_write(pdf_path, &unmasked).is_err());
    let attestation = render_redacted_export(
        &store,
        &no_blobs(),
        "demo-ws",
        &[],
        ExportFormat::Attestation,
    )
    .unwrap();
    assert!(attestation.content.contains("Exposed GitHub Token"));

    // Report path traversal guard
    let ws = Path::new("/tmp/ws");
    assert!(validated_report_path(ws, "penta-report.html").is_ok());
    assert!(validated_report_path(ws, "penta-report.sarif").is_ok());
    assert!(validated_report_path(ws, "penta-report.pdf").is_ok());
    assert!(validated_report_path(ws, "../escape.html").is_err());
    assert!(validated_report_path(ws, "bad.exe").is_err());
}

#[test]
fn a_clean_pdf_report_is_saved_unchanged_by_the_secret_gate() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    for i in 0..8 {
        store
            .upsert_finding(
                &FindingRecord {
                    id: format!("F-{i}"),
                    title: format!("IDOR on invoice {i}"),
                    severity: ["critical", "high", "medium", "low"][i % 4].into(),
                    vuln_class: "sql_injection_error".into(),
                    status: "candidate".into(),
                    asset_id: Some("origin:shop.example.test".into()),
                    traffic_id: Some(i as i64 + 1),
                    summary: "GET https://shop.example.test/api/invoices/102?id=7 returned \
                          another tenant's invoice (HTTP 200)."
                        .into(),
                    poc_script: Some(
                        "curl -i -H 'Accept: application/json' \
                     https://shop.example.test/api/invoices/102"
                            .into(),
                    ),
                    created_at_ms: 1_700_000_000_000 + i as i64,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
        store
            .record_finding_retest(
                &format!("F-{i}"),
                1_700_000_100_000,
                "still_vulnerable",
                Some(200),
                "still 200",
                Some(&format!("{i:x}").repeat(64)[..64]),
            )
            .unwrap();
    }
    let pdf = render_redacted_export(&store, &no_blobs(), "shop", &[], ExportFormat::Pdf).unwrap();
    assert_eq!(pdf.secrets_redacted, 0);
    let saved = host::report_content_to_write(Path::new("/tmp/ws/reports/r.pdf"), &pdf.content)
        .expect("a clean PDF is not refused");
    assert_eq!(saved, &*pdf.content);
}

#[test]
fn a_secret_like_workspace_name_is_masked_before_layout_and_does_not_stop_the_save() {
    let token = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
    let store = WorkspaceStore::open_in_memory().unwrap();
    for name in [
        format!("lab {token}"),
        "lab password=Zq7Lm2Xa4Kp9".to_string(),
    ] {
        for format in [ExportFormat::Pdf, ExportFormat::Attestation] {
            let out = render_redacted_export(&store, &no_blobs(), &name, &[], format).unwrap();
            let file = Path::new("/tmp/ws/reports/r").with_extension(format.extension());
            host::report_content_to_write(&file, &out.content).unwrap();
            let shown = match format {
                ExportFormat::Pdf => drawn(&out.content),
                _ => out.content.to_string(),
            };
            assert!(
                !shown.contains(&token) && !shown.contains("Zq7Lm2Xa4Kp9"),
                "{shown}"
            );
            assert!(shown.contains("REDACTED"), "{shown}");
            assert!(out.secrets_redacted > 0, "{format:?}");
        }
    }
}

#[test]
fn passive_alert_promotion_creates_finding_evidence_and_deduplicates() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let tid = store
        .record_traffic(&TrafficRecord {
            id: 0,
            timestamp_ms: 3000,
            method: "GET".into(),
            host: "app.example.test".into(),
            path: "/users/101".into(),
            status_code: 200,
            ..TrafficRecord::default()
        })
        .unwrap();

    store
        .record_passive_alert(&PassiveAlertRecord {
            id: 0,
            traffic_id: Some(tid),
            rule_id: "missing-csp".into(),
            severity: "medium".into(),
            title: "Missing Content-Security-Policy Header".into(),
            host: "app.example.test".into(),
            path: "/users/101".into(),
            evidence: "Response lacked Content-Security-Policy header".into(),
            promoted_finding_id: None,
            created_at_ms: 3001,
        })
        .unwrap();
    let alert_id = store.list_passive_alerts(10).unwrap()[0].id;

    let (finding, created) = promote_passive_alert_in_store(&store, alert_id).unwrap();
    assert!(created);
    assert_eq!(finding.vuln_class, "missing-csp");
    assert_eq!(store.list_findings().unwrap().len(), 1);
    // Nothing has been verified, so both records are claims.
    let evidence = store.list_finding_evidence(Some(&finding.id)).unwrap();
    assert_eq!(
        evidence
            .iter()
            .map(|e| e.poe_level.as_str())
            .collect::<Vec<_>>(),
        ["L1"]
    );
    assert_eq!(store.list_finding_triages().unwrap()[0].poe_level, "L1");
    let alerts = store.list_passive_alerts(10).unwrap();
    assert_eq!(
        alerts[0].promoted_finding_id.as_deref(),
        Some(finding.id.as_str())
    );

    // A second passive alert on a sibling numeric ID path (/users/202) produces a distinct
    // alert row but collapses to the exact same normalized finding fingerprint (/users/{id}).
    let tid2 = store
        .record_traffic(&TrafficRecord {
            id: 0,
            timestamp_ms: 3001,
            method: "GET".into(),
            host: "app.example.test".into(),
            path: "/users/202".into(),
            status_code: 200,
            ..TrafficRecord::default()
        })
        .unwrap();
    store
        .record_passive_alert(&PassiveAlertRecord {
            id: 0,
            traffic_id: Some(tid2),
            rule_id: "missing-csp".into(),
            severity: "medium".into(),
            title: "Missing Content-Security-Policy Header".into(),
            host: "app.example.test".into(),
            path: "/users/202".into(),
            evidence: "Duplicate alert on sibling user ID".into(),
            promoted_finding_id: None,
            created_at_ms: 3002,
        })
        .unwrap();
    let dup_alert_id = store
        .list_passive_alerts(10)
        .unwrap()
        .into_iter()
        .find(|a| a.id != alert_id)
        .unwrap()
        .id;
    let (reused, created_second) = promote_passive_alert_in_store(&store, dup_alert_id).unwrap();
    assert!(!created_second);
    assert_eq!(reused.id, finding.id);
    assert_eq!(store.list_findings().unwrap().len(), 1);
}

#[test]
fn an_alert_over_http_on_port_443_is_not_promoted_into_the_one_of_the_site() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    for (scheme, host) in [
        (domain::TrafficScheme::Https, "app.example.test"),
        (domain::TrafficScheme::Http, "app.example.test:443"),
    ] {
        let traffic_id = store
            .record_traffic(&TrafficRecord {
                method: "GET".into(),
                host: host.into(),
                path: "/".into(),
                scheme,
                ..TrafficRecord::default()
            })
            .unwrap();
        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: Some(traffic_id),
                rule_id: "missing-csp".into(),
                severity: "medium".into(),
                title: "Missing Content-Security-Policy Header".into(),
                host: host.into(),
                path: "/".into(),
                evidence: String::new(),
                promoted_finding_id: None,
                created_at_ms: 1,
            })
            .unwrap();
    }
    let mut alerts = store.list_passive_alerts(10).unwrap();
    alerts.sort_by_key(|alert| alert.id);
    assert_eq!(alerts.len(), 2);
    for alert in alerts {
        assert!(promote_passive_alert_in_store(&store, alert.id).unwrap().1);
    }
}

#[test]
fn coverage_entry_validation_enforces_canonical_outcomes() {
    let ok = validate_coverage_entry(
        "cov-1".into(),
        "/api/orders".into(),
        "IDOR".into(),
        "no_issue_found",
        String::new(),
        "Verified 403".into(),
    );
    assert!(ok.is_ok());

    let bad_outcome = validate_coverage_entry(
        "cov-2".into(),
        "/api/orders".into(),
        "IDOR".into(),
        "made_up_outcome",
        String::new(),
        String::new(),
    );
    assert!(bad_outcome.is_err());

    let empty_surface = validate_coverage_entry(
        "cov-3".into(),
        "   ".into(),
        "IDOR".into(),
        "ruled_out",
        String::new(),
        String::new(),
    );
    assert!(empty_surface.is_err());

    // No outcome is recorded without saying how it was tested.
    for outcome in agent::CANONICAL_COVERAGE_OUTCOMES {
        for note in ["", "  \n"] {
            let entry = validate_coverage_entry(
                "cov-4".into(),
                "/api/orders".into(),
                "IDOR".into(),
                outcome,
                String::new(),
                note.into(),
            );
            assert!(entry.is_err(), "{outcome}");
        }
    }
}

#[test]
fn an_origin_is_what_the_http_client_reads_from_the_url() {
    use super::model::origin_of;
    let same = |a: &str, b: &str| {
        let (a, b) = (origin_of(a), origin_of(b));
        assert!(a.is_some() && b.is_some());
        a == b
    };
    // The scheme's own port is the same as none; a mixed-case host is the lower-case one.
    assert!(same(
        "https://Shop.Example/a?b=1",
        "https://shop.example:443/"
    ));
    assert!(same("http://shop.example/", "http://shop.example:80/"));
    assert!(!same("http://shop.example/", "https://shop.example/"));
    assert!(!same("https://shop.example/", "https://shop.example:8443/"));
    assert!(same(
        "https://shop.example:8443/",
        "https://SHOP.example:8443/x"
    ));
    // What stands before the @ is a login, not the host.
    assert!(same(
        "https://shop.example@evil.test/",
        "https://evil.test/"
    ));
    assert!(!same(
        "https://shop.example@evil.test/",
        "https://shop.example/"
    ));
    // The client reads a backslash as a slash: the host ends there.
    assert!(same(
        "https://evil.test\\@app.test/x",
        "https://evil.test/@app.test/x"
    ));
    assert!(!same(
        "https://evil.test\\@app.test/x",
        "https://app.test/x"
    ));
    // A name outside ASCII is its punycode form.
    assert!(same(
        "https://bücher.example/",
        "https://xn--bcher-kva.example/"
    ));
    assert!(same(
        "https://[::1]:3000/x",
        "https://[0:0:0:0:0:0:0:1]:3000"
    ));
    assert!(!same("https://[::1]:3000/", "https://[::1]/"));
    for refused in ["ftp://shop.example/", "not a url", "https://", ""] {
        assert!(origin_of(refused).is_none(), "{refused}");
    }
}

fn recorded_headers() -> HeaderList {
    let mut h = HeaderList::new();
    h.push("Accept", "*/*");
    h.push("Accept-Language", "en");
    h.push("Content-Type", "application/json");
    h.push("User-Agent", "pentest");
    h.push("Authorization", "Bearer secret");
    h.push("cookie", "sid=1");
    h.push("Proxy-Authorization", "Basic x");
    h.push("X-API-Key", "k");
    h.push("X-Auth-Token", "t");
    h.push("X-CSRF-Token", "c");
    h.push("X-XSRF-TOKEN", "c");
    h
}

#[test]
fn a_retest_replays_the_recorded_request_only_at_the_recorded_origin() {
    use super::model::{origin_of, retest_request};
    let recorded = origin_of("https://shop.example/api/invoices/1");
    let sent = retest_request(
        recorded.as_ref(),
        "https://SHOP.example:443/api/invoices/2",
        recorded_headers(),
        b"{\"x\":1}".to_vec(),
    )
    .unwrap();
    assert_eq!(sent.headers.len(), 11);
    assert_eq!(sent.body, b"{\"x\":1}");
    assert_eq!(sent.left_out, None);
}

#[test]
fn a_retest_elsewhere_sends_only_neutral_headers_and_no_body_and_says_so() {
    use super::model::{RETEST_WITHOUT_CREDENTIALS, origin_of, retest_request};
    let recorded = origin_of("https://app.target.com/api/invoices/1");
    for url in [
        "https://evil.test/api/invoices/1",
        "https://app.target.com:8443/api/invoices/1",
        "http://app.target.com/api/invoices/1",
        "https://app.target.com@evil.test/",
        // The client sends this to evil.target.com, whatever it looks like.
        "https://evil.target.com\\@app.target.com/x",
        "https://xn--pp-qma.target.com/",
    ] {
        let sent = retest_request(
            recorded.as_ref(),
            url,
            recorded_headers(),
            b"secret body".to_vec(),
        )
        .unwrap();
        let names: Vec<String> = sent.headers.into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            names,
            ["Accept", "Accept-Language", "Content-Type", "User-Agent"],
            "{url}"
        );
        assert!(sent.body.is_empty(), "{url}");
        assert_eq!(sent.left_out, Some(RETEST_WITHOUT_CREDENTIALS), "{url}");
    }
}

#[test]
fn a_retest_goes_to_the_address_that_was_compared_and_refuses_one_that_does_not_parse() {
    use super::model::{origin_of, retest_request};
    let recorded = origin_of("https://app.target.com/");
    let sent = retest_request(
        recorded.as_ref(),
        " https://evil.target.com\\@app.target.com/x ",
        HeaderList::new(),
        Vec::new(),
    )
    .unwrap();
    // The request goes to the parsed origin, with the path as it was written.
    assert_eq!(sent.url, "https://evil.target.com\\@app.target.com/x");
    for bad in ["garbage", "ftp://app.target.com/", "https://"] {
        let refused = retest_request(recorded.as_ref(), bad, HeaderList::new(), Vec::new());
        assert!(refused.unwrap_err().contains(bad), "{bad}");
    }
}

#[test]
fn a_retest_with_no_known_recorded_origin_sends_no_credentials() {
    use super::model::{RETEST_UNKNOWN_ORIGIN, retest_request};
    let sent = retest_request(
        None,
        "https://app.target.com/x",
        recorded_headers(),
        b"body".to_vec(),
    )
    .unwrap();
    let names: Vec<String> = sent.headers.into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        names,
        ["Accept", "Accept-Language", "Content-Type", "User-Agent"]
    );
    assert!(sent.body.is_empty());
    assert_eq!(sent.left_out, Some(RETEST_UNKNOWN_ORIGIN));
    // With nothing recorded there is nothing to leave out, and nothing to say.
    let bare = retest_request(
        None,
        "https://app.target.com/x",
        HeaderList::new(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(bare.left_out, None);
}

#[test]
fn a_poc_address_is_curls_address_argument_and_a_backslash_in_it_is_refused() {
    use super::model::poc_request;
    let url = |poc: &str| poc_request(poc).unwrap().unwrap().1;
    assert_eq!(url("curl 'https://a.test/x'"), "https://a.test/x");
    assert_eq!(url("curl https://a.test/x -H 'A: b'"), "https://a.test/x");
    assert_eq!(url("curl \"https://a.test/x\";"), "https://a.test/x");
    // An address in a header or the referer is not the request's.
    assert_eq!(
        url(
            "curl -H 'Origin: https://other.test' -e https://ref.test -X POST --data 'u=https://z.test' https://a.test/x"
        ),
        "https://a.test/x"
    );
    assert_eq!(url("curl -i --url https://a.test/y"), "https://a.test/y");
    assert_eq!(
        url("curl -i \\\n  https://a.test/z \\\n  -H 'A: b'"),
        "https://a.test/z"
    );
    // Text that is not a curl line: its first address.
    assert_eq!(
        url("Open https://a.test/p in a browser."),
        "https://a.test/p"
    );
    assert_eq!(poc_request("no address here").unwrap(), None);
    // A backslash is refused with the address in the message, not cut at.
    for poc in [
        "curl https://evil.test\\@app.test/x",
        "curl 'https://evil.test\\@app.test/x'",
        "see https://evil.test\\@app.test/x",
    ] {
        let refused = poc_request(poc).unwrap_err();
        assert!(refused.contains("backslash"), "{poc}: {refused}");
        assert_eq!(extract_request_from_poc(poc), None, "{poc}");
    }
}

#[test]
fn binding_evidence_needs_a_recorded_exchange_and_a_poe_level() {
    use super::model::bind_evidence_in_store;
    let store = WorkspaceStore::open_in_memory().unwrap();
    store
        .upsert_finding(
            &FindingRecord {
                id: "F-1".into(),
                title: "t".into(),
                severity: "high".into(),
                vuln_class: "CWE-79".into(),
                status: "candidate".into(),
                asset_id: None,
                traffic_id: None,
                summary: String::new(),
                poc_script: None,
                created_at_ms: 1,
            },
            domain::VerdictSource::Scan,
        )
        .unwrap();
    let bind = |tid, level: &str| {
        bind_evidence_in_store(&store, "F-1".into(), tid, level.into(), "n".into())
    };
    let missing = bind(999, "L2").unwrap_err();
    assert!(missing.contains("999"), "{missing}");

    let record = TrafficRecord {
        method: "GET".into(),
        host: "shop.example".into(),
        path: "/".into(),
        ..TrafficRecord::default()
    };
    let tid = store.record_traffic_timed(&record, "", "", None).unwrap();
    let level = bind(tid, "L9").unwrap_err();
    assert!(level.contains("L9"), "{level}");
    assert!(store.list_findings().unwrap().len() == 1);
    assert!(bind(tid, "L2").is_ok());
}

#[test]
fn a_report_exists_when_its_file_is_in_the_reports_folder() {
    use super::host::report_exists;
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        report_exists(dir.path(), "r.md"),
        Ok(false),
        "no folder yet"
    );
    std::fs::create_dir(dir.path().join("reports")).unwrap();
    assert_eq!(report_exists(dir.path(), "r.md"), Ok(false));
    std::fs::write(dir.path().join("reports").join("r.md"), "x").unwrap();
    assert_eq!(report_exists(dir.path(), "r.md"), Ok(true));
    // A volume that ignores case holds `R.md` as the same file.
    assert_eq!(report_exists(dir.path(), "R.md"), Ok(true));
    assert!(report_exists(dir.path(), "../r.md").is_err());
}

#[test]
fn the_queue_lists_one_class_and_names_each() {
    use super::model::{OTHER_CLASS, class_cell, class_choices, class_slot};
    let issues = vec![
        lane_issue("f-xss", "high", "CWE-79", FindingLane::Candidate),
        lane_issue("f-idor", "high", "CWE-639", FindingLane::Candidate),
        lane_issue("f-odd", "high", "no-such-class", FindingLane::Candidate),
    ];
    let slot = |id: &str| {
        class_slot(
            &issues
                .iter()
                .find(|i| i.finding.id == id)
                .unwrap()
                .finding
                .vuln_class,
        )
    };
    assert_eq!(slot("f-xss"), 2);
    assert_eq!(slot("f-idor"), 0);
    assert_eq!(slot("f-odd"), OTHER_CLASS);
    assert_eq!(queue_rows(&issues, None, Some(2)), [0]);
    assert_eq!(queue_rows(&issues, None, Some(OTHER_CLASS)), [2]);
    assert_eq!(queue_rows(&issues, None, None).len(), 3);
    // "All classes", the ten, "Not in the Top 10".
    assert_eq!(class_choices().len(), OTHER_CLASS + 2);
    assert_eq!(class_cell("CWE-79"), "A03 Injection");
    assert_eq!(class_cell("no-such-class"), "Other");
}

#[test]
fn every_report_export_masks_an_opaque_credential_header() {
    const HEADER: &str = "Authorization: Bearer opaquecredentialvalue";
    let store = WorkspaceStore::open_in_memory().unwrap();
    store
        .upsert_finding(
            &FindingRecord {
                id: "F-1".to_string(),
                title: "Token accepted".to_string(),
                severity: "high".to_string(),
                vuln_class: "CWE-287".to_string(),
                status: "verified".to_string(),
                asset_id: None,
                traffic_id: None,
                summary: format!("Replayed with {HEADER}"),
                poc_script: None,
                created_at_ms: 1,
            },
            domain::VerdictSource::Scan,
        )
        .unwrap();
    let mut written: Vec<String> = [
        ExportFormat::Html,
        ExportFormat::Markdown,
        ExportFormat::Json,
        ExportFormat::Csv,
        ExportFormat::Sarif,
        ExportFormat::Pdf,
        ExportFormat::Attestation,
    ]
    .into_iter()
    .map(|format| {
        render_redacted_export(&store, &no_blobs(), "lab", &[HEADER.to_string()], format)
            .unwrap()
            .content
            .to_string()
    })
    .collect();
    written.push(
        super::host::report_content_to_write(
            Path::new("report.md"),
            &ReportContent::Text(HEADER.into()),
        )
        .unwrap(),
    );
    let blob = super::model::build_retest_evidence_blob(&proxy::ReplayResponse {
        traffic_id: 1,
        status_code: 200,
        headers: HeaderList::default(),
        body: Vec::new(),
        body_utf8: HEADER.to_string(),
        duration_ms: 1,
        http_version: Default::default(),
        connection_reused: false,
        withheld: None,
    });
    written.push(String::from_utf8(blob).unwrap());
    for copy in written {
        assert!(!copy.contains("opaquecredential"), "{copy}");
    }
}

/// An empty password or key field is an ordinary finding; no export is broken by it.
#[test]
fn a_finding_ending_in_a_credential_name_leaves_every_export_readable() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    for (id, ending) in [
        ("F-1", "password="),
        ("F-2", "api_key="),
        ("F-3", "cookie="),
    ] {
        store
            .upsert_finding(
                &FindingRecord {
                    id: id.to_string(),
                    title: format!("Empty {ending}"),
                    severity: "high".to_string(),
                    vuln_class: format!("CWE-{}", id.len() + ending.len()),
                    status: "verified".to_string(),
                    asset_id: Some(format!("endpoint:/login?user=admin&{ending}")),
                    traffic_id: None,
                    summary: format!("POST /login with user=admin&{ending}"),
                    poc_script: Some(format!("curl 'http://t/?{ending}'")),
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
    }
    let export = |format| {
        render_redacted_export(&store, &no_blobs(), "lab", &[], format)
            .unwrap()
            .content
            .to_string()
    };
    for format in [ExportFormat::Json, ExportFormat::Sarif] {
        let out = export(format);
        let read: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
        assert!(read.is_object(), "{out}");
    }
    let csv = export(ExportFormat::Csv);
    // No field here holds a line break or a comma, so lines are rows.
    let columns: Vec<usize> = csv.lines().map(|l| l.matches(',').count()).collect();
    assert!(
        columns.len() == 4 && columns.iter().all(|&n| n == columns[0]),
        "{csv}"
    );
}

/// A report is masked again as it is saved; a CSV keeps its columns through that.
#[test]
fn saving_a_csv_report_keeps_its_columns() {
    let csv = "id,summary,severity\n1,Authorization: opaquecredentialvalue,high\n";
    let saved = super::host::report_content_to_write(
        Path::new("findings.csv"),
        &ReportContent::Text(csv.into()),
    )
    .unwrap();
    assert_eq!(
        saved,
        "id,summary,severity\n1,Authorization: [REDACTED],high\n"
    );
}

#[test]
fn an_apostrophe_before_a_password_leaves_none_of_it_in_csv_or_markdown() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    store
        .upsert_finding(
            &FindingRecord {
                id: "F-1".to_string(),
                title: "Login error".to_string(),
                severity: "high".to_string(),
                vuln_class: "CWE-532".to_string(),
                status: "verified".to_string(),
                asset_id: None,
                traffic_id: None,
                summary: "Couldn't log in with password='?Zq7Lm2Xa4Kp9' (401)".to_string(),
                poc_script: Some("it's in config: api_key: '+Zq7Lm2Xa4Kp9'".to_string()),
                created_at_ms: 1,
            },
            domain::VerdictSource::Scan,
        )
        .unwrap();
    for format in [ExportFormat::Csv, ExportFormat::Markdown] {
        let out = render_redacted_export(&store, &no_blobs(), "lab", &[], format)
            .unwrap()
            .content
            .to_string();
        assert!(!out.contains("Zq7Lm2Xa4Kp9"), "{out}");
    }
}

/// Ways a report quotes a credential; `$` stands for the canary.
const QUOTED: [&str; 11] = [
    r#"Response body: {"api_key": "$", "ok": true}"#,
    r#"{"password": "$"}"#,
    r#"{"client_secret":"$"}"#,
    r#"{"Authorization": "$", "x-api-key": "$"}"#,
    r#"{"Set-Cookie": "sid=$"}"#,
    r#"[["Cookie","sid=$"]]"#,
    r#"{"name":"Cookie","value":"sid=$"}"#,
    "{'password': '$'}",
    r#"{"cookie": "sid=$"}"#,
    r#"ne of the message", "password": "?$", "email": "a@b"#,
    r#"ne of the message","client_secret":"=$","x":1"#,
];

/// The text a PDF library reads from a PDF, without spaces and line breaks, so that a value
/// broken over lines is whole again.
fn drawn(pdf: &str) -> String {
    pdf_extract::extract_text_from_mem(pdf.as_bytes())
        .unwrap()
        .split_whitespace()
        .collect()
}

/// Every row of `csv` has as many fields as its header.
fn assert_table(csv: &str) {
    let (mut quoted, mut fields, mut width) = (false, 1, None);
    for c in csv.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => fields += 1,
            '\n' if !quoted => {
                assert_eq!(*width.get_or_insert(fields), fields, "{csv}");
                fields = 1;
            }
            _ => {}
        }
    }
    assert!(!quoted, "{csv}");
}

/// Every element of the report that is opened is closed again.
fn assert_markup(html: &str) {
    for name in ["html", "body", "div", "p", "pre", "table", "tr", "td", "li"] {
        let opened =
            html.matches(&format!("<{name}>")).count() + html.matches(&format!("<{name} ")).count();
        assert_eq!(
            opened,
            html.matches(&format!("</{name}>")).count(),
            "<{name}> in {html}"
        );
    }
}

#[test]
fn no_format_shows_a_credential_a_finding_quotes() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let mut canaries = Vec::new();
    let mut quote = |shape: &str| {
        let canary = format!("Zq{:02}Lm7Xa4Kp9", canaries.len());
        canaries.push(canary.clone());
        shape.replace('$', &canary)
    };
    for (i, shape) in QUOTED.iter().enumerate() {
        let id = format!("F-{i}");
        store
            .upsert_finding(
                &FindingRecord {
                    id: id.clone(),
                    title: format!("Leak {i}"),
                    severity: "high".into(),
                    vuln_class: "CWE-532".into(),
                    status: "verified".into(),
                    asset_id: Some(format!("origin:h{i}.example.test")),
                    traffic_id: Some(1),
                    summary: quote(shape),
                    poc_script: Some(quote(shape)),
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
        store
            .bind_finding_evidence(&FindingEvidenceRecord {
                id: 0,
                finding_id: id.clone(),
                traffic_id: 1,
                poe_level: "L2".into(),
                note: quote(shape),
                created_at_ms: 1,
            })
            .unwrap();
        store
            .record_finding_retest(&id, 2, "still_vulnerable", Some(200), &quote(shape), None)
            .unwrap();
        store
            .upsert_coverage_entry(
                &validate_coverage_entry(
                    format!("C-{i}"),
                    quote(shape),
                    "Secrets".into(),
                    "reported",
                    quote(shape),
                    quote(shape),
                )
                .unwrap(),
            )
            .unwrap();
        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: None,
                rule_id: format!("R-{i}"),
                severity: "high".into(),
                title: quote(shape),
                host: "h.example.test".into(),
                path: "/".into(),
                evidence: quote(shape),
                promoted_finding_id: None,
                created_at_ms: 1,
            })
            .unwrap();
    }
    for format in ExportFormat::ALL {
        let out = render_redacted_export(&store, &no_blobs(), "lab", &[], format).unwrap();
        let name = Path::new("/tmp/ws/reports/r").with_extension(format.extension());
        let saved = host::report_content_to_write(&name, &out.content).unwrap();
        let text = if format == ExportFormat::Pdf {
            drawn(&saved)
        } else {
            saved.clone()
        };
        let shown: Vec<&String> = canaries.iter().filter(|c| text.contains(*c)).collect();
        assert!(shown.is_empty(), "{format:?} shows {shown:?}\n{text}");
        match format.extension() {
            "json" | "sarif" => {
                serde_json::from_str::<serde_json::Value>(&saved).unwrap();
            }
            "csv" => assert_table(&saved),
            "html" => assert_markup(&saved),
            _ => {}
        }
    }
}

#[test]
fn a_masked_pdf_saves_wherever_its_lines_wrap() {
    let phrases = [
        "curl -H 'Authorization: Bearer $' https://api.lab/v1",
        "Authorization: Bearer $",
        "The endpoint requires an Authorization: Bearer header for every call",
    ];
    for phrase in phrases {
        let phrase = phrase.replace('$', "Zq7Lm2Xa4Kp9");
        for filler in 0..110 {
            let store = WorkspaceStore::open_in_memory().unwrap();
            let text = format!("{} {phrase}", "a".repeat(filler));
            store
                .upsert_finding(
                    &FindingRecord {
                        id: "F-1".into(),
                        title: "Token".into(),
                        severity: "high".into(),
                        vuln_class: "CWE-532".into(),
                        status: "verified".into(),
                        asset_id: None,
                        traffic_id: None,
                        summary: text.clone(),
                        poc_script: Some(text),
                        created_at_ms: 1,
                    },
                    domain::VerdictSource::Scan,
                )
                .unwrap();
            let pdf =
                render_redacted_export(&store, &no_blobs(), "lab", &[], ExportFormat::Pdf).unwrap();
            let saved =
                host::report_content_to_write(Path::new("/tmp/ws/reports/r.pdf"), &pdf.content);
            assert!(saved.is_ok(), "{filler}: {phrase}");
        }
    }
}

#[test]
fn a_pdf_that_was_not_masked_is_refused_however_its_lines_wrap() {
    let token = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
    let secrets = [
        "password=Zq7Lm2Xa4Kp9".to_string(),
        "Authorization: Bearer Zq7Lm2Xa4Kp9".to_string(),
        // Too long for one line: the value itself is broken.
        format!("client_secret={}", "Zq7Lm2Xa4Kp9".repeat(12)),
        token,
    ];
    for secret in secrets {
        for filler in 0..110 {
            let item = domain::EnrichedFinding {
                verdict: Default::default(),
                screenshots: Vec::new(),
                finding: FindingRecord {
                    id: "F-1".into(),
                    title: "Token".into(),
                    severity: "high".into(),
                    vuln_class: "CWE-532".into(),
                    status: "verified".into(),
                    asset_id: None,
                    traffic_id: None,
                    summary: format!("{} {secret}", "a".repeat(filler)),
                    poc_script: None,
                    created_at_ms: 1,
                },
                triage: None,
                evidence: Vec::new(),
                cvss4: None,
                retests: Vec::new(),
            };
            let pdf =
                domain::export_findings_pdf("lab", &[item], 0, &|text: &str| text.to_string())
                    .unwrap();
            let pdf = ReportContent::Pdf(pdf);
            // Judged by what was drawn, whatever the file is called.
            for name in ["/tmp/ws/reports/r.pdf", "/tmp/ws/reports/r.md"] {
                let saved = host::report_content_to_write(Path::new(name), &pdf);
                assert!(saved.is_err(), "{filler}: {secret} as {name}");
            }
        }
    }
}

/// Words a field may hold around a credential: names, separators and what a line may end in.
const JUNK: &[&str] = &[
    "password",
    "Authorization:",
    "Cookie:",
    "Bearer",
    "Basic",
    "token",
    "api_key",
    "client_secret",
    "secret",
    "=",
    ":",
    " ",
    "\n",
    "(",
    ")",
    "\"",
    "'",
    "`",
    "\\",
    "{",
    "}",
    "[",
    "]",
    ",",
    ";",
    "&",
    "?",
    "<",
    ">",
    "|",
    "é",
    "—",
    "漢",
    "{{vault:env/role}}",
    "[REDACTED]",
    "word",
    "https://h.test/a?x=1",
    "a-rather-long-run-of-words-that-leaves-no-room-on-the-line-",
];

/// Ways a field writes a credential; `$` stands for the canary.
const PLANTED: [&str; 6] = [
    "password=$",
    "Authorization: Bearer $",
    r#"{"password": "$"}"#,
    "api_key: '$'",
    "Cookie: sid=$",
    "curl -H 'Authorization: Bearer $' https://api.lab/v1",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn a_finding_with_a_secret_in_any_field_saves_in_every_format_without_it(
        fields in proptest::collection::vec(
            proptest::collection::vec(proptest::sample::select(JUNK), 0..24),
            8,
        ),
        planted in proptest::sample::select(&PLANTED[..]),
        into in 0..8usize,
    ) {
        const CANARY: &str = "Zq7Lm2Xa4Kp9";
        let mut fields: Vec<String> = fields.iter().map(|words| words.concat()).collect();
        fields[into] = format!("{} {}", fields[into], planted.replace('$', CANARY));
        let [title, summary, poc, class, note, retest, asset, workspace] =
            <[String; 8]>::try_from(fields).unwrap();
        let store = WorkspaceStore::open_in_memory().unwrap();
        store
            .upsert_finding(&FindingRecord {
                id: "F-1".into(),
                title: format!("T {title}"),
                severity: "high".into(),
                vuln_class: format!("C {class}"),
                status: "verified".into(),
                asset_id: Some(asset),
                traffic_id: Some(1),
                summary,
                poc_script: Some(poc),
                created_at_ms: 1,
            }, domain::VerdictSource::Scan)
            .unwrap();
        store
            .bind_finding_evidence(&FindingEvidenceRecord {
                id: 0,
                finding_id: "F-1".into(),
                traffic_id: 1,
                poe_level: "L2".into(),
                note,
                created_at_ms: 1,
            })
            .unwrap();
        store
            .record_finding_retest("F-1", 2, "still_vulnerable", Some(200), &retest, None)
            .unwrap();
        for format in ExportFormat::ALL {
            let out = render_redacted_export(&store, &no_blobs(), &workspace, &[], format).unwrap();
            let name = Path::new("/tmp/ws/reports/r").with_extension(format.extension());
            let saved = host::report_content_to_write(&name, &out.content);
            prop_assert!(saved.is_ok(), "{:?}: {:?}", format, out.content.readable());
            let text = if format == ExportFormat::Pdf {
                drawn(&out.content)
            } else {
                saved.unwrap()
            };
            prop_assert!(!text.contains(CANARY), "{:?}\n{}", format, text);
        }
    }
}

/// What captions of security evidence are made of, and what breaks Markdown and HTML.
const CAPTION_WORDS: &[&str] = &[
    "password",
    "password:",
    "Password=",
    "Cookie:",
    "Session Cookie: sid=",
    "x-api-key:",
    "Authorization: Bearer ",
    "token=",
    "api_key=",
    "-----BEGIN PRIVATE KEY-----",
    "abc123def456ghi789",
    "[",
    "]",
    "(",
    ")",
    "![",
    "](",
    "`",
    "```",
    "\n",
    "\r\n",
    "\"",
    "'",
    "<",
    ">",
    "*",
    "|",
    " ",
    "Sign-in form, ",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(250))]

    #[test]
    fn a_screenshot_is_in_the_saved_report_whatever_its_texts_say(
        caption in proptest::collection::vec(proptest::sample::select(CAPTION_WORDS), 0..8),
        alt in proptest::collection::vec(proptest::sample::select(CAPTION_WORDS), 0..8),
    ) {
        const CANARY: &str = "Zq7Lm2Xa4Kp9";
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.upsert_finding(&issue("F-1", "IDOR", "high", "verified").finding, domain::VerdictSource::Scan).unwrap();
        let dir = std::env::temp_dir().join("penta-findings-caption-blobs");
        let blobs = domain::BlobStore::open(dir).unwrap();
        let shot = store
            .add_finding_attachment(
                domain::NewAttachment {
                    finding_id: "F-1",
                    file_name: "s.png",
                    bytes: include_bytes!("../../../tests/fixtures/screenshot.png"),
                },
                &blobs,
                &::protect::screenshot::ScreenshotSanitizer,
                1,
            )
            .unwrap();
        store
            .set_attachment_text(
                &shot.id,
                &format!("{} password: {CANARY}", caption.concat()),
                &alt.concat(),
            )
            .unwrap();
        for (format, link) in [
            (ExportFormat::Markdown, format!("](r.assets/{}", shot.id)),
            (ExportFormat::Html, "<img src=\"data:image/png;base64,".to_string()),
        ] {
            let out = render_redacted_export(&store, &blobs, "lab", &[], format).unwrap();
            let name = Path::new("/tmp/ws/reports/r").with_extension(format.extension());
            let saved = host::report_content_to_write(&name, &out.content).unwrap();
            prop_assert_eq!(saved.matches(&link).count(), 1, "{:?}: {}", format, saved);
            prop_assert!(!saved.contains(CANARY), "{:?}: {}", format, saved);
        }
    }
}

#[test]
fn a_report_saved_under_another_extension_still_writes_its_pictures() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let folder = tempfile::tempdir().unwrap();
    let host = crate::host::Host::open(folder.path()).unwrap();
    let store = WorkspaceStore::open_in_memory().unwrap();
    store
        .upsert_finding(
            &issue("F-1", "IDOR", "high", "verified").finding,
            domain::VerdictSource::Scan,
        )
        .unwrap();
    let blobs = domain::BlobStore::open(folder.path().join("blobs")).unwrap();
    store
        .add_finding_attachment(
            domain::NewAttachment {
                finding_id: "F-1",
                file_name: "s.png",
                bytes: include_bytes!("../../../tests/fixtures/screenshot.png"),
            },
            &blobs,
            &::protect::screenshot::ScreenshotSanitizer,
            1,
        )
        .unwrap();
    for (format, name) in [
        (ExportFormat::Markdown, "as-markdown.json"),
        (ExportFormat::Html, "as-html.csv"),
    ] {
        let out = render_redacted_export(&store, &blobs, "lab", &[], format).unwrap();
        let saved = runtime
            .block_on(host.findings_save_report(name.to_string(), out.content))
            .unwrap();
        let saved = std::fs::read_to_string(saved).unwrap();
        if format == ExportFormat::Markdown {
            let link = saved
                .split("](")
                .filter_map(|rest| rest.split(')').next())
                .find(|link| link.starts_with("as-markdown.assets/"))
                .unwrap_or_else(|| panic!("no link to the picture: {saved}"));
            let report = Path::new(name);
            let reports = host.workspace_dir.join("reports");
            assert!(reports.join(link).is_file(), "{link} beside {report:?}");
        } else {
            assert!(
                saved.contains("<img src=\"data:image/png;base64,"),
                "{saved}"
            );
        }
    }
}

#[test]
fn an_edit_saves_only_what_the_person_changed_on_the_form() {
    let mut row = issue("F-1", "IDOR on invoices", "high", "accepted_risk");
    row.poe_level = "L2".to_string();
    let mut draft = Draft::of(&row);
    draft.title = "IDOR on every invoice".to_string();
    assert_eq!(
        draft.set_by_hand(),
        edit::Set::default(),
        "a new title only"
    );
    assert_eq!(draft.status, "accepted_risk", "shown as itself");

    draft.status = "false_positive".to_string();
    let set = draft.set_by_hand();
    assert_eq!(set.triage.as_deref(), Some("false_positive"));
    assert_eq!((set.poe, set.note), (None, None));

    let new = Draft::new_finding().set_by_hand();
    assert_eq!(
        new.triage, None,
        "a new finding is not judged by being saved"
    );
}

#[test]
fn every_verdict_word_is_said_as_the_domain_says_it() {
    let words = english();
    for lane in FindingLane::ALL {
        for state in [
            "pending",
            "confirmed",
            "false_positive",
            "fixed",
            "duplicate",
            "ignored",
            "wont_fix",
            "accepted_risk",
            "closed",
            "dismissed",
        ] {
            let label = domain::finding_verdict_label(state, "pending", lane);
            assert_eq!(words.get(super::words::verdict_key(label)), label);
        }
    }
}

#[test]
fn a_retest_a_persons_verdict_held_off_says_the_finding_was_not_changed() {
    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    let app = crate::App::new(&dir, true);
    let store = WorkspaceStore::open_in_memory().unwrap();
    let told = |id: &str, judged: Option<&str>, verdict: &str| {
        store
            .upsert_finding(
                &issue(id, id, "high", "pending").finding,
                domain::VerdictSource::Scan,
            )
            .unwrap();
        if let Some(state) = judged {
            store
                .set_findings_triage_state(&[id.to_string()], state)
                .unwrap();
        }
        let recorded = store
            .record_finding_retest_with_events(
                &domain::FindingRetestInput {
                    finding_id: id,
                    timestamp_ms: 10,
                    verdict,
                    status_code: Some(200),
                    summary: "Seen.",
                    evidence_blob_hash: None,
                    given_by: domain::VerdictBy::Run,
                },
                None,
            )
            .unwrap();
        let run = store.list_finding_retests(Some(id)).unwrap().remove(0);
        retest_toast(&app, &run, recorded.effect)
    };

    let (tone, words) = told("F-1", Some("fixed"), "still_vulnerable");
    assert_eq!(tone, Tone::Warning);
    assert!(words.contains("disagrees with your verdict"), "{words}");

    // A duplicate hears nothing from a run, which is not a disagreement to answer.
    let (tone, words) = told("F-2", Some("duplicate"), "fixed");
    assert_eq!(tone, Tone::Warning);
    assert!(words.contains("Your verdict stays"), "{words}");

    // A run that could not tell held nothing off.
    let (_, words) = told("F-3", Some("confirmed"), "inconclusive");
    assert!(
        !words.contains("your verdict") && !words.contains("Your verdict"),
        "{words}"
    );

    let (tone, words) = told("F-4", None, "fixed");
    assert_eq!(tone, Tone::Success);
    assert_eq!(words, "Retest: Fixed. Seen.");
}

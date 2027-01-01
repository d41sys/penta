//! Integration tests for GitHub Issue #119:
//! - Idempotent `MIGRATION_0010` (`llm_telemetry`, `binary_triage_reports`, fingerprint index)
//! - Atomic `upsert_finding_dedup_with_fingerprint` and fingerprint-preserving `update_finding_triage_preserving_fingerprint`
//! - Hypothesis close/reopen transition invariants in `upsert_hypothesis`
//! - LLM provider telemetry recording, listing clamp, and aggregation summaries
//! - Static reverse-engineering binary triage persistence and `sha256` deduplication

use domain::{
    FindingRecord, HypothesisRecord, StoreError, WorkspaceStore, compute_finding_fingerprint,
};

/// The fingerprint of a finding whose asset is the endpoint it was found on.
fn fingerprint_of(finding: &FindingRecord) -> String {
    let endpoint = finding.asset_id.as_deref().unwrap_or_default();
    compute_finding_fingerprint(&finding.vuln_class, endpoint, endpoint)
}

#[test]
fn upsert_finding_dedup_collapses_matching_fingerprints_and_inserts_distinct()
-> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;

    let f1 = FindingRecord {
        id: "F-IDOR-1".to_string(),
        title: "IDOR on /api/invoices/101".to_string(),
        severity: "medium".to_string(),
        vuln_class: "CWE-639".to_string(),
        status: "candidate".to_string(),
        asset_id: Some("endpoint:https://api.lab.local:443/api/invoices/101".to_string()),
        traffic_id: None,
        summary: "Initial candidate detection".to_string(),
        poc_script: None,
        created_at_ms: 1_000,
    };
    let (id1, dedup1) = store.upsert_finding_dedup_with_fingerprint(
        &f1,
        &fingerprint_of(&f1),
        domain::VerdictSource::Scan,
    )?;
    assert_eq!(id1, "F-IDOR-1");
    assert!(!dedup1);

    let expected_fp = compute_finding_fingerprint(
        "CWE-639",
        "endpoint:https://api.lab.local:443/api/invoices/101",
        "endpoint:https://api.lab.local:443/api/invoices/101",
    );
    assert_eq!(
        store.find_finding_by_fingerprint(&expected_fp)?,
        Some("F-IDOR-1".to_string())
    );

    // Second finding uses alias vuln_class + different numeric ID + HTTP default port:
    // canonical fingerprint matches F-IDOR-1 and must deduplicate atomically in place.
    let f2 = FindingRecord {
        id: "F-IDOR-2".to_string(),
        title: "BOLA invoice leak".to_string(),
        severity: "critical".to_string(),
        vuln_class: "idor".to_string(),
        status: "verified".to_string(),
        asset_id: Some("endpoint:http://api.lab.local:80/api/invoices/999".to_string()),
        traffic_id: Some(42),
        summary: "Confirmed cross-tenant invoice read via PoC replay".to_string(),
        poc_script: Some("curl -s http://api.lab.local/api/invoices/999".to_string()),
        created_at_ms: 2_000,
    };
    let (id2, dedup2) = store.upsert_finding_dedup_with_fingerprint(
        &f2,
        &fingerprint_of(&f2),
        domain::VerdictSource::Scan,
    )?;
    assert_eq!(id2, "F-IDOR-1");
    assert!(dedup2);

    // Zero duplicate rows created; severity, status, summary, poc_script, and traffic_id elevated.
    let all = store.list_findings()?;
    assert_eq!(all.len(), 1);
    let stored = store
        .get_finding("F-IDOR-1")?
        .ok_or("deduplicated finding F-IDOR-1 missing")?;
    assert_eq!(stored.severity, "critical");
    assert_eq!(stored.status, "verified");
    assert_eq!(
        stored.summary,
        "Confirmed cross-tenant invoice read via PoC replay"
    );
    assert_eq!(stored.traffic_id, Some(42));
    assert_eq!(
        stored.poc_script.as_deref(),
        Some("curl -s http://api.lab.local/api/invoices/999")
    );

    // Fingerprint remains preserved intact in finding_triage.
    assert_eq!(
        store.find_finding_by_fingerprint(&expected_fp)?,
        Some("F-IDOR-1".to_string())
    );

    // Distinct vulnerability class produces a distinct fingerprint and inserts a new row.
    let f3 = FindingRecord {
        id: "F-SQLI-1".to_string(),
        title: "SQL injection on /api/search".to_string(),
        severity: "high".to_string(),
        vuln_class: "CWE-89".to_string(),
        status: "verified".to_string(),
        asset_id: Some("endpoint:https://api.lab.local/api/search?q=test".to_string()),
        traffic_id: None,
        summary: "Boolean-based SQLi in q parameter".to_string(),
        poc_script: None,
        created_at_ms: 3_000,
    };
    let (id3, dedup3) = store.upsert_finding_dedup_with_fingerprint(
        &f3,
        &fingerprint_of(&f3),
        domain::VerdictSource::Scan,
    )?;
    assert_eq!(id3, "F-SQLI-1");
    assert!(!dedup3);
    assert_eq!(store.list_findings()?.len(), 2);

    // Explicit fingerprint deduplication also works and preserves custom fingerprints.
    let custom_fp = "custom-scanner-fp-0001";
    let f4 = FindingRecord {
        id: "F-CUSTOM-1".to_string(),
        title: "Header misconfiguration".to_string(),
        severity: "low".to_string(),
        vuln_class: "cors".to_string(),
        status: "candidate".to_string(),
        asset_id: Some("origin:app.lab.local".to_string()),
        traffic_id: None,
        summary: "Initial scan hit".to_string(),
        poc_script: None,
        created_at_ms: 4_000,
    };
    let (id4, dedup4) =
        store.upsert_finding_dedup_with_fingerprint(&f4, custom_fp, domain::VerdictSource::Scan)?;
    assert_eq!(id4, "F-CUSTOM-1");
    assert!(!dedup4);

    let f5 = FindingRecord {
        id: "F-CUSTOM-DUP".to_string(),
        severity: "high".to_string(),
        summary: "Elevated after credentialed CORS check".to_string(),
        ..f4
    };
    let (id5, dedup5) =
        store.upsert_finding_dedup_with_fingerprint(&f5, custom_fp, domain::VerdictSource::Scan)?;
    assert_eq!(id5, "F-CUSTOM-1");
    assert!(dedup5);
    assert_eq!(store.list_findings()?.len(), 3);
    assert_eq!(
        store.find_finding_by_fingerprint(custom_fp)?,
        Some("F-CUSTOM-1".to_string())
    );
    Ok(())
}

#[test]
fn a_proof_or_note_write_never_wipes_the_fingerprint_or_the_verdict()
-> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;

    let finding = FindingRecord {
        id: "F-TRIAGE-1".to_string(),
        title: "Reflected XSS in /profile".to_string(),
        severity: "high".to_string(),
        vuln_class: "CWE-79".to_string(),
        status: "verified".to_string(),
        asset_id: Some("endpoint:https://web.lab.local/profile?name=test".to_string()),
        traffic_id: None,
        summary: "Unsanitized reflection in profile banner".to_string(),
        poc_script: None,
        created_at_ms: 1_000,
    };
    let (fid, deduped) = store.upsert_finding_dedup_with_fingerprint(
        &finding,
        &fingerprint_of(&finding),
        domain::VerdictSource::Scan,
    )?;
    assert_eq!(fid, "F-TRIAGE-1");
    assert!(!deduped);

    let original_fp = store
        .list_finding_triages()?
        .into_iter()
        .find(|t| t.finding_id == "F-TRIAGE-1")
        .ok_or("triage row missing after the upsert")?
        .fingerprint;
    assert!(!original_fp.is_empty());

    store.set_finding_proof(
        "F-TRIAGE-1",
        Some("L3"),
        Some("Verified DOM execution in headless browser"),
    )?;
    // What is not given stays.
    store.set_finding_proof("F-TRIAGE-1", None, None)?;

    let after = store
        .list_finding_triages()?
        .into_iter()
        .find(|t| t.finding_id == "F-TRIAGE-1")
        .ok_or("triage row missing after the update")?;
    assert_eq!(after.fingerprint, original_fp);
    assert_eq!(after.triage_status, "pending");
    assert_eq!(after.poe_level, "L3");
    assert_eq!(
        after.verification_note,
        "Verified DOM execution in headless browser"
    );
    assert_eq!(
        store.find_finding_by_fingerprint(&original_fp)?,
        Some("F-TRIAGE-1".to_string())
    );
    assert!(matches!(
        store.set_finding_proof("F-DOES-NOT-EXIST", Some("L2"), None),
        Err(StoreError::FindingNotFound(_))
    ));
    Ok(())
}

#[test]
fn upsert_hypothesis_enforces_close_and_reopen_invariants() -> Result<(), Box<dyn std::error::Error>>
{
    let store = WorkspaceStore::open_in_memory()?;

    // 1. Open hypothesis inserts cleanly without close_reason.
    let open_hyp = HypothesisRecord {
        id: "hyp-idor-1".to_string(),
        hypothesis: "Tenant isolation missing on /api/invoices/{id}".to_string(),
        direction: "Replay Alice token against Bob invoice".to_string(),
        status: "open".to_string(),
        close_reason: String::new(),
        new_evidence: String::new(),
        reopen_reason: String::new(),
        updated_at_ms: 1_000,
    };
    store.upsert_hypothesis(&open_hyp)?;

    // 2. Closing to any terminal state (closed, refuted, confirmed) without close_reason fails closed.
    for terminal in ["closed", "refuted", "confirmed", " CLOSED "] {
        let bad_close = HypothesisRecord {
            status: terminal.to_string(),
            close_reason: "   ".to_string(),
            updated_at_ms: 1_100,
            ..open_hyp.clone()
        };
        let res = store.upsert_hypothesis(&bad_close);
        assert!(
            matches!(res, Err(StoreError::InvalidHypothesisTransition(_))),
            "closing to '{terminal}' without close_reason must be rejected"
        );
    }
    let after_failed_closes = store.list_hypotheses()?;
    assert_eq!(after_failed_closes.len(), 1);
    assert_eq!(after_failed_closes[0].status, "open");

    // 3. Closing with a non-empty close_reason succeeds.
    let closed_hyp = HypothesisRecord {
        status: "refuted".to_string(),
        close_reason: "Server returned 403 Forbidden across all tested invoice IDs".to_string(),
        updated_at_ms: 1_200,
        ..open_hyp.clone()
    };
    store.upsert_hypothesis(&closed_hyp)?;

    // 4. Reopening from a closed state without BOTH new_evidence AND reopen_reason fails closed.
    for target_open in ["open", "active", "investigating", "reopened"] {
        let missing_both = HypothesisRecord {
            status: target_open.to_string(),
            new_evidence: String::new(),
            reopen_reason: String::new(),
            updated_at_ms: 1_300,
            ..closed_hyp.clone()
        };
        assert!(
            matches!(
                store.upsert_hypothesis(&missing_both),
                Err(StoreError::InvalidHypothesisTransition(_))
            ),
            "reopening to '{target_open}' without evidence/reason must fail"
        );

        let missing_evidence = HypothesisRecord {
            status: target_open.to_string(),
            new_evidence: "   ".to_string(),
            reopen_reason: "New endpoint discovered".to_string(),
            updated_at_ms: 1_301,
            ..closed_hyp.clone()
        };
        assert!(matches!(
            store.upsert_hypothesis(&missing_evidence),
            Err(StoreError::InvalidHypothesisTransition(_))
        ));

        let missing_reason = HypothesisRecord {
            status: target_open.to_string(),
            new_evidence: "GraphQL invoiceById bypasses REST middleware".to_string(),
            reopen_reason: "  ".to_string(),
            updated_at_ms: 1_302,
            ..closed_hyp.clone()
        };
        assert!(matches!(
            store.upsert_hypothesis(&missing_reason),
            Err(StoreError::InvalidHypothesisTransition(_))
        ));
    }

    // State remains refuted after rejected reopen attempts.
    assert_eq!(store.list_hypotheses()?[0].status, "refuted");

    // A typo'd status is neither open nor closed: it must not slip past the reopen rule.
    let typo_status = HypothesisRecord {
        status: "opne".to_string(),
        updated_at_ms: 1_350,
        ..closed_hyp.clone()
    };
    assert!(matches!(
        store.upsert_hypothesis(&typo_status),
        Err(StoreError::InvalidInput(_))
    ));
    assert_eq!(store.list_hypotheses()?[0].status, "refuted");

    // 5. Reopening succeeds when BOTH non-empty new_evidence and reopen_reason are provided.
    let reopened_hyp = HypothesisRecord {
        status: "reopened".to_string(),
        new_evidence: "POST /graphql invoiceById(id: 102) returned Bob's invoice with HTTP 200"
            .to_string(),
        reopen_reason: "Alternative GraphQL resolver lacks tenant authorization check".to_string(),
        updated_at_ms: 1_400,
        ..closed_hyp
    };
    store.upsert_hypothesis(&reopened_hyp)?;

    let persisted = store.list_hypotheses()?;
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].status, "reopened");
    assert_eq!(
        persisted[0].new_evidence,
        "POST /graphql invoiceById(id: 102) returned Bob's invoice with HTTP 200"
    );
    assert_eq!(
        persisted[0].reopen_reason,
        "Alternative GraphQL resolver lacks tenant authorization check"
    );
    Ok(())
}

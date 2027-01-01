use domain::{
    CvssV4Metrics, EPSS_CATALOG, EpssEntry, EpssScore, Exploitation, ExposureFactor,
    FindingEvidenceRecord, FindingLane, FindingRecord, FindingTriageRecord, KEV_CATALOG, KevEntry,
    PocReplayRecord, PriorityInputs, PriorityTier, ProvenFinding, RansomwareCampaignUse,
    SsvcDecision, WorkspaceStore, compute_priority, enrich_findings,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const VECTOR: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

fn inputs(
    cvss: Option<f64>,
    in_kev: bool,
    epss: Option<f64>,
    exposure: ExposureFactor,
    automatable: bool,
    total: bool,
) -> Result<PriorityInputs, Box<dyn std::error::Error>> {
    Ok(PriorityInputs {
        cvss,
        in_kev,
        epss: epss.map(EpssScore::new).transpose()?,
        exposure,
        automatable,
        technical_impact_total: total,
    })
}

#[test]
fn kev_listed_automatable_total_impact_is_act_and_p0() -> TestResult {
    let p = compute_priority(&inputs(
        Some(9.3),
        true,
        Some(0.9),
        ExposureFactor::ExternalInternet,
        true,
        true,
    )?);
    assert_eq!(p.exploitation, Exploitation::Active);
    assert_eq!(p.ssvc, SsvcDecision::Act);
    assert_eq!(p.tier, Some(PriorityTier::P0Critical));
    Ok(())
}

#[test]
fn high_epss_means_poc_and_low_epss_or_no_data_means_none() -> TestResult {
    let high = compute_priority(&inputs(
        Some(9.3),
        false,
        Some(0.5),
        ExposureFactor::ExternalInternet,
        true,
        true,
    )?);
    assert_eq!(high.exploitation, Exploitation::Poc);
    assert_eq!(high.ssvc, SsvcDecision::Attend);
    assert!(high.tier >= Some(PriorityTier::P1High));

    for epss in [Some(0.01), None] {
        let low = compute_priority(&inputs(
            Some(9.3),
            false,
            epss,
            ExposureFactor::ExternalInternet,
            true,
            true,
        )?);
        assert_eq!(low.exploitation, Exploitation::None);
        assert_eq!(low.ssvc, SsvcDecision::TrackStar);
    }
    Ok(())
}

#[test]
fn ssvc_table_cells_and_local_only_step_down() -> TestResult {
    let cell = |kev: bool,
                epss: Option<f64>,
                auto: bool,
                total: bool,
                exp|
     -> Result<_, Box<dyn std::error::Error>> {
        Ok(compute_priority(&inputs(Some(5.0), kev, epss, exp, auto, total)?).ssvc)
    };
    use ExposureFactor::{ExternalInternet as Ext, LocalOnly as Local};
    assert_eq!(cell(true, None, true, false, Ext)?, SsvcDecision::Attend);
    assert_eq!(cell(true, None, false, true, Ext)?, SsvcDecision::Attend);
    assert_eq!(
        cell(true, None, false, false, Ext)?,
        SsvcDecision::TrackStar
    );
    assert_eq!(
        cell(false, Some(0.2), false, true, Ext)?,
        SsvcDecision::Attend
    );
    assert_eq!(
        cell(false, Some(0.2), false, false, Ext)?,
        SsvcDecision::Track
    );
    assert_eq!(cell(false, None, false, true, Ext)?, SsvcDecision::Track);
    assert_eq!(cell(true, None, true, true, Local)?, SsvcDecision::Attend);
    Ok(())
}

#[test]
fn no_cvss_no_kev_no_epss_stays_low() -> TestResult {
    let p = compute_priority(&inputs(
        None,
        false,
        None,
        ExposureFactor::LocalOnly,
        false,
        false,
    )?);
    assert_eq!(
        p.tier, None,
        "no CVSS score means unscored, not low priority"
    );
    assert_eq!(p.ssvc, SsvcDecision::Track);
    Ok(())
}

fn finding(id: &str) -> FindingRecord {
    FindingRecord {
        id: id.to_string(),
        title: "t".to_string(),
        severity: "high".to_string(),
        vuln_class: "CWE-79".to_string(),
        status: "verified".to_string(),
        asset_id: None,
        traffic_id: None,
        summary: String::new(),
        poc_script: None,
        created_at_ms: 1,
    }
}

#[test]
fn stored_vector_drives_score_and_unscored_findings_have_none() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    store.upsert_finding(&finding("F-1"), domain::VerdictSource::Scan)?;
    store.upsert_finding(&finding("F-2"), domain::VerdictSource::Scan)?;
    store.set_finding_cvss4_vector("F-1", VECTOR, 10)?;
    assert!(
        store
            .set_finding_cvss4_vector("F-1", "CVSS:4.0/AV:N", 11)
            .is_err()
    );
    assert!(store.set_finding_cvss4_vector("F-404", VECTOR, 11).is_err());

    let vectors = store.list_finding_cvss4_vectors()?;
    let findings = store.list_findings()?;
    let enriched = enrich_findings(&findings, &[], &[], &vectors);
    let f1 = enriched
        .iter()
        .find(|e| e.finding.id == "F-1")
        .ok_or("F-1")?;
    let f2 = enriched
        .iter()
        .find(|e| e.finding.id == "F-2")
        .ok_or("F-2")?;
    assert!((f1.cvss4.as_ref().ok_or("score")?.score - 9.3).abs() < f64::EPSILON);
    assert!(f2.cvss4.is_none());
    assert_eq!(
        CvssV4Metrics::from_vector(&vectors[0].vector)?.vector(),
        VECTOR
    );
    Ok(())
}

fn kev(cve: &str) -> KevEntry {
    KevEntry {
        cve_id: cve.to_string(),
        vendor_project: "v".to_string(),
        product: "p".to_string(),
        vulnerability_name: "n".to_string(),
        date_added: "2024-01-01".to_string(),
        due_date: "2024-01-22".to_string(),
        known_ransomware_campaign_use: RansomwareCampaignUse::Unknown,
        short_description: None,
        required_action: None,
    }
}

#[test]
fn kev_replace_is_wholesale_epss_merges_and_staleness_is_flagged() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let day = 86_400_000;
    assert!(
        store.catalog_status(KEV_CATALOG, 0, day)?.stale,
        "never fetched is stale"
    );

    store.replace_kev_catalog(&[kev("CVE-2024-0001"), kev("CVE-2024-0002")], 1_000)?;
    store.replace_kev_catalog(&[kev("CVE-2024-0003")], 2_000)?;
    assert!(!store.is_in_kev("CVE-2024-0001")?);
    assert!(store.is_in_kev("cve-2024-0003")?);
    assert_eq!(store.load_kev_catalog()?.len(), 1);
    assert!(!store.catalog_status(KEV_CATALOG, 2_000 + day, day)?.stale);
    assert!(store.catalog_status(KEV_CATALOG, 2_001 + day, day)?.stale);

    let e = |cve: &str, p: f64| EpssEntry {
        cve_id: cve.to_string(),
        epss: p,
        percentile: None,
        date: None,
    };
    store.upsert_epss_scores(&[e("CVE-2024-0003", 0.4)], 3_000)?;
    store.upsert_epss_scores(&[e("CVE-2024-0009", 0.1)], 4_000)?;
    assert!(
        (store.get_epss_score("CVE-2024-0003")?.ok_or("kept")?.epss - 0.4).abs() < f64::EPSILON
    );
    assert_eq!(
        store
            .catalog_status(EPSS_CATALOG, 4_000, day)?
            .fetched_at_ms,
        Some(4_000)
    );
    Ok(())
}

#[test]
fn deleting_a_finding_removes_its_stored_vector() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    store.upsert_finding(&finding("F-1"), domain::VerdictSource::Scan)?;
    store.set_finding_cvss4_vector("F-1", VECTOR, 10)?;
    store.delete_findings(&["F-1".to_string()])?;
    assert!(store.list_finding_cvss4_vectors()?.is_empty());
    Ok(())
}

fn triage(id: &str) -> FindingTriageRecord {
    FindingTriageRecord {
        finding_id: id.to_string(),
        fingerprint: "fp".to_string(),
        poe_level: "L3".to_string(),
        triage_status: "confirmed".to_string(),
        verification_note: "n".to_string(),
        updated_at_ms: 5,
    }
}

#[test]
fn a_proven_finding_is_written_whole_or_not_at_all() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let f = finding("F-1");
    let t = triage("F-1");
    let replay = |id: &str| PocReplayRecord {
        id: 0,
        finding_id: id.to_string(),
        timestamp_ms: 5,
        passed: true,
        exit_code: 0,
        evidence_blob_hash: None,
    };
    let evidence = [FindingEvidenceRecord {
        id: 0,
        finding_id: "F-1".to_string(),
        traffic_id: 1,
        poe_level: "L2".to_string(),
        note: "n".to_string(),
        created_at_ms: 5,
    }];
    // The replay row names a finding that does not exist: the whole write is refused.
    let bad = replay("F-404");
    let failed = store.record_proven_finding(&ProvenFinding {
        finding: &f,
        cvss4_vector: Some(VECTOR),
        lane: FindingLane::Exploited,
        triage: &t,
        evidence: &evidence,
        replay: Some(&bad),
        retest_check: Some("{}"),
    });
    assert!(failed.is_err());
    assert!(store.list_findings()?.is_empty(), "no partial finding");
    assert!(store.list_finding_triages()?.is_empty());
    assert_eq!(store.finding_retest_check("F-1")?, None);

    let good = replay("F-1");
    store.record_proven_finding(&ProvenFinding {
        finding: &f,
        cvss4_vector: Some(VECTOR),
        lane: FindingLane::Exploited,
        triage: &t,
        evidence: &evidence,
        replay: Some(&good),
        retest_check: Some("{}"),
    })?;
    assert_eq!(store.list_findings()?.len(), 1);
    assert_eq!(store.list_finding_triages()?.len(), 1);
    assert_eq!(store.list_finding_cvss4_vectors()?.len(), 1);
    assert_eq!(store.list_poc_replays("F-1")?.len(), 1);
    assert_eq!(store.list_finding_evidence(Some("F-1"))?.len(), 1);
    assert_eq!(store.finding_retest_check("F-1")?.as_deref(), Some("{}"));
    // The saved check goes with the finding.
    store.delete_findings(&["F-1".to_string()])?;
    assert_eq!(store.finding_retest_check("F-1")?, None);
    Ok(())
}

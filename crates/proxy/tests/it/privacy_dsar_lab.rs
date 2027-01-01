//! Live loopback integration tests for Sprint 7 Adversarial Privacy Red Team & DSAR
//! Right-to-Erasure Verifier against bundled `penta-lab` (`lab-05-privacy-dsar`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use domain::{EventBus, EventKind, HeaderList, WorkspaceStore};
use lab::{find_lab, start_practice_lab};
use policy::ScopePolicy;
use proxy::{
    DsarVerdict, DsarVerifyConfig, PreConsentAuditConfig, PreConsentExchange, PrivacyAuditError,
    PrivacyFindingCategory, ReplayRequest, audit_pre_consent_traffic_with_config,
    compute_dsar_canary_hash, compute_dsar_verification_receipt, replay_request,
    verify_dsar_erasure,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn dsar_verifier_detects_retained_cache_pii_and_passes_after_purge() -> TestResult {
    assert!(find_lab("lab-05-privacy-dsar").is_some());

    let lab = start_practice_lab(0).await?;
    assert!(lab.addr.ip().is_loopback());
    let base = lab.base_url();

    let policy = ScopePolicy::new(vec![lab.addr.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();

    // 1. Seed a synthetic DSAR test subject via scoped replay_request
    let subject_id = "dsar-live-01";
    let canary_email = "dsar-canary-live-01@example.test";
    let canary_phone = "+1-555-0177";
    let seed_body = format!(r#"{{"email":"{canary_email}","phone":"{canary_phone}"}}"#);
    let mut seed_headers = HeaderList::new();
    seed_headers.push("Content-Type", "application/json");
    let seed_resp = replay_request(
        &ReplayRequest {
            method: "POST".to_string(),
            url: format!("{base}/dsar/seed/{subject_id}"),
            headers: seed_headers,
            body: seed_body.into_bytes(),
        },
        &policy,
        &store,
        None,
        Some(&bus),
    )
    .await?;
    assert_eq!(seed_resp.status_code, 200);

    let profile_url = format!("{base}/dsar/profile/{subject_id}");
    let cache_url = format!("{base}/dsar/cache/{subject_id}");

    // 2. Run DSAR verifier against DELETE /dsar/erase/{subject} (WITHOUT purge_cache):
    //    primary profile is deleted, but secondary analytics cache still retains PII!
    let retained_cfg = DsarVerifyConfig {
        subject_id: subject_id.to_string(),
        canary_marker: canary_email.to_string(),
        extra_canary_markers: vec![canary_phone.to_string()],
        erasure_method: "DELETE".to_string(),
        erasure_url: format!("{base}/dsar/erase/{subject_id}"),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls: vec![profile_url.clone(), cache_url.clone()],
        run_pre_check: true,
        case_insensitive_match: true,
    };

    let retained_report =
        verify_dsar_erasure(&retained_cfg, &policy, &store, None, Some(&bus)).await?;
    assert_eq!(retained_report.verdict, DsarVerdict::RetainedPii);
    assert!(retained_report.pre_check_performed);
    assert!(retained_report.pre_erasure_found);
    assert_eq!(retained_report.erasure_status_code, Some(200));
    assert!(retained_report.erasure_traffic_id.is_some());
    assert_eq!(retained_report.endpoint_statuses.len(), 2);
    assert_eq!(
        retained_report.endpoint_statuses[0].post_erasure_status,
        Some(404)
    );
    assert!(!retained_report.endpoint_statuses[0].post_erasure_canary_found);
    assert_eq!(
        retained_report.endpoint_statuses[1].post_erasure_status,
        Some(200)
    );
    assert!(retained_report.endpoint_statuses[1].post_erasure_canary_found);

    assert_eq!(retained_report.retained_locations.len(), 1);
    assert_eq!(retained_report.retained_locations[0].url, cache_url);
    assert_eq!(retained_report.retained_locations[0].status_code, 200);
    assert_eq!(retained_report.retained_locations[0].location, "body");

    // Verify deterministic domain-separated BLAKE3 canary hash & receipt (never leaks raw canary!)
    let expected_canary_hash = compute_dsar_canary_hash(canary_email, &[canary_phone.to_string()]);
    assert_eq!(retained_report.canary_hash, expected_canary_hash);
    let expected_receipt = compute_dsar_verification_receipt(
        subject_id,
        &expected_canary_hash,
        DsarVerdict::RetainedPii,
        &retained_report.endpoint_statuses,
        &retained_report.unseen_markers,
    );
    assert_eq!(retained_report.verification_receipt, expected_receipt);

    let report_json = serde_json::to_string(&retained_report)?;
    assert!(!report_json.contains(canary_email));
    assert!(!report_json.contains(canary_phone));

    let bus_events = bus.snapshot();
    assert!(
        bus_events
            .iter()
            .any(|ev| ev.kind == EventKind::FindingVerified)
    );
    for ev in &bus_events {
        let ev_json = serde_json::to_string(ev)?;
        assert!(!ev_json.contains(canary_email));
        assert!(!ev_json.contains(canary_phone));
    }

    // 3. Explicitly purge the secondary cache, then re-verify with run_pre_check: false. Nothing
    //    is retained, but the marker was not seen before, so erasure is not claimed.
    let purge_resp = replay_request(
        &ReplayRequest {
            method: "POST".to_string(),
            url: format!("{base}/dsar/cache/purge/{subject_id}"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
        &policy,
        &store,
        None,
        Some(&bus),
    )
    .await?;
    assert_eq!(purge_resp.status_code, 200);

    let post_purge_cfg = DsarVerifyConfig {
        run_pre_check: false,
        ..retained_cfg
    };
    let post_purge_report =
        verify_dsar_erasure(&post_purge_cfg, &policy, &store, None, Some(&bus)).await?;
    assert_eq!(post_purge_report.verdict, DsarVerdict::Unconfirmed);
    assert!(post_purge_report.retained_locations.is_empty());
    assert!(
        post_purge_report
            .endpoint_statuses
            .iter()
            .all(|ep| ep.post_erasure_status == Some(404) && !ep.post_erasure_canary_found)
    );

    // 4. End-to-end clean erasure with ?purge_cache=true on default seeded subject `alice-dsar`
    let clean_cfg = DsarVerifyConfig {
        subject_id: "alice-dsar".to_string(),
        canary_marker: "dsar-canary-alice@example.test".to_string(),
        extra_canary_markers: vec!["+1-555-0199".to_string()],
        erasure_method: "DELETE".to_string(),
        erasure_url: format!("{base}/dsar/erase/alice-dsar?purge_cache=true"),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls: vec![
            format!("{base}/dsar/profile/alice-dsar"),
            format!("{base}/dsar/cache/alice-dsar"),
        ],
        run_pre_check: true,
        case_insensitive_match: true,
    };
    let clean_report = verify_dsar_erasure(&clean_cfg, &policy, &store, None, Some(&bus)).await?;
    assert_eq!(clean_report.verdict, DsarVerdict::Erased);
    assert!(clean_report.pre_erasure_found);
    assert!(clean_report.retained_locations.is_empty());
    assert_eq!(
        clean_report.verification_receipt,
        compute_dsar_verification_receipt(
            "alice-dsar",
            &clean_report.canary_hash,
            DsarVerdict::Erased,
            &clean_report.endpoint_statuses,
            &clean_report.unseen_markers,
        )
    );

    // 5. Missing subject triggers PreCheckNotFound without sending an erasure request
    let missing_cfg = DsarVerifyConfig {
        subject_id: "ghost-subject".to_string(),
        canary_marker: "dsar-canary-ghost@example.test".to_string(),
        extra_canary_markers: Vec::new(),
        erasure_method: "DELETE".to_string(),
        erasure_url: format!("{base}/dsar/erase/ghost-subject"),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls: vec![format!("{base}/dsar/profile/ghost-subject")],
        run_pre_check: true,
        case_insensitive_match: true,
    };
    let missing_report =
        verify_dsar_erasure(&missing_cfg, &policy, &store, None, Some(&bus)).await?;
    assert_eq!(missing_report.verdict, DsarVerdict::PreCheckNotFound);
    assert!(!missing_report.pre_erasure_found);
    assert_eq!(missing_report.erasure_status_code, None);
    assert_eq!(missing_report.erasure_traffic_id, None);

    lab.shutdown();
    Ok(())
}

#[tokio::test]
async fn dsar_verifier_fails_closed_under_passive_only_lock() -> TestResult {
    let lab = start_practice_lab(0).await?;
    let base = lab.base_url();

    let locked_policy =
        ScopePolicy::new(vec![lab.addr.to_string()], vec![], true).with_passive_only_lock(true);
    let store = WorkspaceStore::open_in_memory()?;

    let cfg = DsarVerifyConfig {
        subject_id: "alice-dsar".to_string(),
        canary_marker: "dsar-canary-alice@example.test".to_string(),
        extra_canary_markers: Vec::new(),
        erasure_method: "DELETE".to_string(),
        erasure_url: format!("{base}/dsar/erase/alice-dsar?purge_cache=true"),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls: vec![format!("{base}/dsar/profile/alice-dsar")],
        run_pre_check: true,
        case_insensitive_match: true,
    };

    let err = verify_dsar_erasure(&cfg, &locked_policy, &store, None, None).await;
    assert!(
        matches!(err, Err(PrivacyAuditError::PolicyDenied(_))),
        "expected passive_only_lock to deny active DSAR erasure fail-closed, got: {err:?}"
    );
    assert!(
        store.list_traffic(10)?.is_empty(),
        "no requests should be dispatched when passive_only_lock blocks erasure upfront"
    );

    // Confirm alice-dsar was untouched on the lab server
    let verify_resp = replay_request(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("{base}/dsar/profile/alice-dsar"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
        &locked_policy,
        &store,
        None,
        None,
    )
    .await?;
    assert_eq!(verify_resp.status_code, 200);
    assert!(
        verify_resp
            .body_utf8
            .contains("dsar-canary-alice@example.test")
    );

    lab.shutdown();
    Ok(())
}

#[tokio::test]
async fn dsar_verifier_fails_closed_on_out_of_scope_and_ssrf_targets() -> TestResult {
    let lab = start_practice_lab(0).await?;
    let base = lab.base_url();
    let store = WorkspaceStore::open_in_memory()?;

    // A. Out-of-scope erasure target
    let other_scope = ScopePolicy::new(vec!["allowed.example.test".to_string()], vec![], true);
    let out_of_scope_cfg = DsarVerifyConfig {
        subject_id: "alice-dsar".to_string(),
        canary_marker: "dsar-canary-alice@example.test".to_string(),
        extra_canary_markers: Vec::new(),
        erasure_method: "DELETE".to_string(),
        erasure_url: format!("{base}/dsar/erase/alice-dsar"),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls: vec![format!("{base}/dsar/profile/alice-dsar")],
        run_pre_check: true,
        case_insensitive_match: true,
    };
    let res_a = verify_dsar_erasure(&out_of_scope_cfg, &other_scope, &store, None, None).await;
    assert!(matches!(res_a, Err(PrivacyAuditError::PolicyDenied(_))));
    assert!(store.list_traffic(10)?.is_empty());

    // B. Out-of-scope verification surface blocks entire run before sending erasure
    let lab_policy = ScopePolicy::new(vec![lab.addr.to_string()], vec![], true);
    let mixed_scope_cfg = DsarVerifyConfig {
        verify_urls: vec![
            format!("{base}/dsar/profile/alice-dsar"),
            "https://evil.outside.test/dsar/cache/alice-dsar".to_string(),
        ],
        ..out_of_scope_cfg.clone()
    };
    let res_b = verify_dsar_erasure(&mixed_scope_cfg, &lab_policy, &store, None, None).await;
    assert!(matches!(res_b, Err(PrivacyAuditError::PolicyDenied(_))));
    assert!(store.list_traffic(10)?.is_empty());

    // C. Loopback target rejected by PinnedResolver SSRF guard when allow_loopback_lab == false
    let no_loopback_policy = ScopePolicy::new(vec![lab.addr.to_string()], vec![], false);
    let res_c =
        verify_dsar_erasure(&out_of_scope_cfg, &no_loopback_policy, &store, None, None).await;
    assert!(
        matches!(res_c, Err(PrivacyAuditError::DnsBlocked(_))),
        "expected dial-time SSRF guard to block loopback when allow_loopback_lab=false, got: {res_c:?}"
    );

    // D. Cloud metadata SSRF IP (169.254.169.254) blocked even if explicitly listed in allow_hosts
    let metadata_policy = ScopePolicy::new(vec!["169.254.169.254".to_string()], vec![], true);
    let metadata_cfg = DsarVerifyConfig {
        subject_id: "meta-test".to_string(),
        canary_marker: "dsar-canary-meta@example.test".to_string(),
        extra_canary_markers: Vec::new(),
        erasure_method: "DELETE".to_string(),
        erasure_url: "http://169.254.169.254/latest/meta-data/erase".to_string(),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls: vec!["http://169.254.169.254/latest/meta-data/".to_string()],
        run_pre_check: true,
        case_insensitive_match: true,
    };
    let res_d = verify_dsar_erasure(&metadata_cfg, &metadata_policy, &store, None, None).await;
    assert!(
        matches!(res_d, Err(PrivacyAuditError::DnsBlocked(_))),
        "expected PinnedResolver to block cloud metadata SSRF IP, got: {res_d:?}"
    );

    lab.shutdown();
    Ok(())
}

#[test]
fn pre_consent_privacy_audit_detects_all_violation_classes_end_to_end() -> TestResult {
    let jwt_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let jwt_pay = URL_SAFE_NO_PAD.encode(r#"{"sub":"u-99","scope":"profile"}"#);
    let jwt = format!("{jwt_hdr}.{jwt_pay}.signature998877");

    let mut cookie_headers = HeaderList::new();
    cookie_headers.push(
        "Set-Cookie",
        "_fbp=fb.1.1700000000.12345; Path=/; Max-Age=7776000",
    );
    cookie_headers.push(
        "Set-Cookie",
        "ad_id=tracker99; Domain=.doubleclick.net; Path=/; Max-Age=2592000; SameSite=None; Secure",
    );

    let mut ref_headers = HeaderList::new();
    ref_headers.push(
        "Referer",
        format!("https://portal.example.test/profile?jwt={jwt}&ssn=234-56-7890"),
    );

    let exchanges = vec![
        PreConsentExchange {
            method: "GET".to_string(),
            url: "https://stats.doubleclick.net/r/collect?email=user%40example.test".to_string(),
            request_headers: ref_headers,
            response_headers: cookie_headers,
            first_party_origin: Some("https://portal.example.test".to_string()),
            consent_granted: false,
            ..PreConsentExchange::default()
        },
        PreConsentExchange {
            method: "POST".to_string(),
            url: "https://fp.partner.test/beacon".to_string(),
            request_body: r#"{"audio_fingerprint":"a1b2c3","canvas_hash":"d4e5f6","zip":"10001","dob":"1988-07-22","gender":"M"}"#.to_string(),
            first_party_origin: Some("https://portal.example.test".to_string()),
            consent_granted: false,
            ..PreConsentExchange::default()
        },
        // First-party essential request should produce zero findings
        PreConsentExchange {
            method: "GET".to_string(),
            url: "https://portal.example.test/api/health".to_string(),
            first_party_origin: Some("https://portal.example.test".to_string()),
            consent_granted: false,
            ..PreConsentExchange::default()
        },
    ];

    let cfg = PreConsentAuditConfig {
        first_party_origins: vec!["https://portal.example.test".to_string()],
        extra_tracker_patterns: Vec::new(),
        max_essential_cookie_age_secs: None,
    };
    let report = audit_pre_consent_traffic_with_config(&exchanges, &cfg);

    assert_eq!(report.exchanges_scanned, 3);
    assert_eq!(report.tracker_beacon_count, 1);
    assert_eq!(report.tracking_cookie_count, 2);
    assert_eq!(report.pii_leak_count, 3); // URL email + Referer JWT + Referer SSN
    assert_eq!(report.fingerprinting_count, 1);
    assert_eq!(report.reidentification_count, 1);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyFindingCategory::PreConsentTrackerBeacon)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyFindingCategory::PreConsentTrackingCookie)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyFindingCategory::UrlQueryPiiLeak)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyFindingCategory::RefererPiiLeak)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyFindingCategory::FingerprintingTelemetry)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyFindingCategory::QuasiIdentifierReidentification)
    );
    assert!(report.findings.iter().all(|f| f.exchange_index != 2));

    Ok(())
}

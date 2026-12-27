//! Tests of the tools' engines.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use ::policy::ScopePolicy;
use domain::{EventBus, WorkspaceStore};
use proxy::abuse_control::run_abuse_control_test;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn tab1_policy_sspm_audits_vulnerable_and_hardened_samples_with_verified_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    let vuln_report = run_policy_sspm_from_inputs(
        &sample_opa_rego(false),
        &sample_kyverno_yaml(false),
        &sample_terraform_hcl(false),
        &sample_sspm_snapshots_json(false),
    )?;

    assert_eq!(vuln_report.artifacts_audited, 3);
    assert_eq!(vuln_report.snapshots_audited, 4);
    assert!(vuln_report.controls_failed >= 10);
    assert!(vuln_report.posture_score < 50);
    assert!(vuln_report.verify_receipt());
    assert_eq!(vuln_report.receipt_blake3.len(), 64);

    let pac_only = filter_policy_findings(&vuln_report.findings, DomainFilter::PolicyAsCode, "");
    let sspm_only = filter_policy_findings(&vuln_report.findings, DomainFilter::Sspm, "");
    let dt_only = filter_policy_findings(&vuln_report.findings, DomainFilter::DeviceTrust, "");
    assert!(!pac_only.is_empty());
    assert!(!sspm_only.is_empty());
    assert!(!dt_only.is_empty());

    let soc2_filtered = filter_policy_findings(&vuln_report.findings, DomainFilter::All, "soc2");
    assert!(!soc2_filtered.is_empty());

    let clean_report = run_policy_sspm_from_inputs(
        &sample_opa_rego(true),
        &sample_kyverno_yaml(true),
        &sample_terraform_hcl(true),
        &sample_sspm_snapshots_json(true),
    )?;
    assert_eq!(clean_report.posture_score, 100);
    assert_eq!(clean_report.controls_failed, 0);
    assert!(clean_report.findings.is_empty());
    assert!(clean_report.verify_receipt());
    Ok(())
}

#[test]
fn tab2_ace_config_bounds_and_live_loopback_rate_limit_verification()
-> Result<(), Box<dyn std::error::Error>> {
    // Reject max_requests exceeding MAX_ACE_REQUESTS
    let over_cap = build_ace_config(&AceFormDraft {
        scenario: AceScenarioKind::RateLimit,
        target_url: "http://127.0.0.1:8789/api",
        method: "GET",
        max_requests_raw: &(MAX_ACE_REQUESTS + 1).to_string(),
        min_delay_ms_raw: "0",
        block_statuses_raw: "429",
        block_markers_raw: "rate limit",
        body_template: "",
        stop_on_first_block: true,
    });
    assert!(over_cap.is_err());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let counter = Arc::new(AtomicUsize::new(0));
            let server_counter = Arc::clone(&counter);

            let server = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let c = Arc::clone(&server_counter);
                    tokio::spawn(async move {
                        let mut buf = [0_u8; 2048];
                        let _ = stream.read(&mut buf).await;
                        let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                        let (status_line, body) = if n >= 3 {
                            ("HTTP/1.1 429 Too Many Requests", r#"{"error":"rate limit hit"}"#)
                        } else {
                            ("HTTP/1.1 200 OK", r#"{"ok":true}"#)
                        };
                        let resp = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });

            let target_url = format!("http://{addr}/api/v1/auth/login");
            let cfg = build_ace_config(&AceFormDraft {
                scenario: AceScenarioKind::RateLimit,
                target_url: &target_url,
                method: "POST",
                max_requests_raw: "6",
                min_delay_ms_raw: "0",
                block_statuses_raw: "429, 403, 423",
                block_markers_raw: "rate limit, locked",
                body_template: r#"{"attempt":{{seq}}}"#,
                stop_on_first_block: true,
            })?;

            let store = WorkspaceStore::open_in_memory()?;
            let bus = EventBus::new();

            // Fail-closed under passive_only_lock
            let allowed_policy =
                ScopePolicy::new(vec![addr.to_string()], vec![], true).for_operator();
            let locked_policy = allowed_policy.clone().with_passive_only_lock(true);
            let denied = run_abuse_control_test(&cfg, &locked_policy, &store, None, Some(&bus)).await;
            assert!(denied.is_err());

            // Fail-closed when out-of-scope
            let out_of_scope_policy =
                ScopePolicy::new(vec!["allowed.example".to_string()], vec![], false).for_operator();
            let oos =
                run_abuse_control_test(&cfg, &out_of_scope_policy, &store, None, Some(&bus)).await;
            assert!(oos.is_err());

            // In-scope live loopback run stops on probe #3 (HTTP 429)
            let report =
                run_abuse_control_test(&cfg, &allowed_policy, &store, None, Some(&bus)).await?;
            assert!(report.control_effective);
            assert_eq!(report.requests_sent, 3);
            assert_eq!(report.blocked_count, 1);
            assert_eq!(report.first_block_index, Some(2));
            assert_eq!(report.first_block_status, Some(429));
            assert_eq!(report.receipt_blake3.len(), 64);

            server.abort();
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
    Ok(())
}

#[test]
fn tab3_compliance_drift_tprm_and_maturity_scorecard_compute_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    let pair: DriftPairInput = serde_json::from_str(&sample_drift_pair_json())?;
    let drift = diff_compliance_snapshots(&pair.baseline, &pair.current)?;
    assert_eq!(drift.framework, FrameworkId::new("soc2"));
    assert_eq!(drift.regressions.len(), 1);
    assert_eq!(drift.improvements.len(), 2);
    assert_eq!(drift.added_controls.len(), 1);
    assert_eq!(drift.removed_controls.len(), 1);

    let bundle: TprmBundleInput = serde_json::from_str(&sample_tprm_bundle_json())?;
    let tprm = draft_tprm_questionnaire(&bundle.questions, &bundle.evidence)?;
    assert_eq!(tprm.total_questions, 3);
    assert_eq!(tprm.evidenced_count, 1);
    assert_eq!(tprm.partially_evidenced_count, 1);
    assert_eq!(tprm.not_evidenced_count, 1);
    assert!(!tprm.answers[0].evidence_digests.is_empty());

    let mat_in: MaturityScorecardInput = serde_json::from_str(&sample_maturity_input_json())?;
    let card = compute_maturity_scorecard(&mat_in)?;
    assert_eq!(card.samm_per_function.len(), 5);
    assert_eq!(card.csf_per_function.len(), 6);
    assert!(!card.gap_recommendations.is_empty());
    assert!(card.overall_samm_score > 0.0 && card.overall_samm_score <= 3.0);
    assert!(card.overall_csf_tier >= 1.0 && card.overall_csf_tier <= 4.0);
    Ok(())
}

#[test]
fn tab4_retest_attestation_redacts_secrets_and_renders_markdown_html_and_board_report()
-> Result<(), Box<dyn std::error::Error>> {
    let att_in: RetestAttestationInput =
        serde_json::from_str(&sample_attestation_input_json(true))?;
    let att = build_retest_attestation(&att_in)?;
    assert!(att.redaction_count >= 2);
    assert_eq!(att.attestation_digest_blake3.len(), 64);
    assert_eq!(att.verified_fixed_count, 2);
    assert_eq!(att.partially_mitigated_count, 1);
    assert_eq!(att.accepted_risk_count, 1);
    assert!(!att.scope_summary.contains("secops.demo@example.test"));
    assert!(
        !att.scope_summary
            .contains("sk-demoAttestSecretKey1234567890abcd")
    );

    let md = render_retest_attestation_markdown(&att)?;
    assert!(md.contains("# Formal Security Retest Attestation Letter"));
    assert!(md.contains(&att.attestation_digest_blake3));
    assert!(!md.contains("secops.demo@example.test"));
    assert!(!md.contains("sk-demoAttestSecretKey1234567890abcd"));

    let html = render_retest_attestation_html(&att)?;
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains(&att.attestation_digest_blake3));
    assert!(!html.contains("secops.demo@example.test"));
    assert!(!html.contains("sk-demoAttestSecretKey1234567890abcd"));

    let pair: DriftPairInput = serde_json::from_str(&sample_drift_pair_json())?;
    let mat_in: MaturityScorecardInput = serde_json::from_str(&sample_maturity_input_json())?;
    let card = compute_maturity_scorecard(&mat_in)?;
    let bundle: TprmBundleInput = serde_json::from_str(&sample_tprm_bundle_json())?;
    let tprm = draft_tprm_questionnaire(&bundle.questions, &bundle.evidence)?;
    let board_html = render_grc_board_report_html(&pair.current, &card, &tprm)?;
    assert!(board_html.contains("Board Security &amp; GRC Posture Report"));
    assert!(board_html.contains("OWASP SAMM"));
    assert!(board_html.contains("NIST CSF 2.0"));

    let w19 = find_builtin_workflow(W19_WORKFLOW_ID).ok_or("W19 workflow missing")?;
    assert!(w19.name.starts_with("W19"));
    assert!(w19.safety.passive_only_lock);

    Ok(())
}

/// Nothing is seeded: a fresh tool set holds no input and no result.
#[test]
fn a_fresh_tool_set_holds_no_input_and_no_report() {
    let st = Checks::default();
    assert!(st.opa_input.is_empty() && st.drift_input.is_empty());
    assert!(st.tprm_input.is_empty() && st.maturity_input.is_empty());
    assert!(st.attestation_input.is_empty() && st.ace_target_url.is_empty());
    assert!(st.policy_report.is_none() && st.drift_report.is_none());
    assert!(st.tprm_report.is_none() && st.maturity_scorecard.is_none());
    assert!(st.attestation.is_none() && st.export_preview.is_none());
    assert!(st.w19_workflow.is_some());
}

/// The Board report renders from the drift's current snapshot: a drift input that stops
/// parsing must not leave the previous snapshot behind for the Board export to use.
#[test]
fn failed_drift_input_drops_the_snapshot_the_board_report_reads() {
    let mut st = Checks {
        drift_input: sample_drift_pair_json(),
        tprm_input: sample_tprm_bundle_json(),
        maturity_input: sample_maturity_input_json(),
        ..Checks::default()
    };
    let run = compute_compliance(&st.drift_input, &st.tprm_input, &st.maturity_input);
    assert_eq!(st.apply_compliance(run), 0);
    assert!(st.drift_current_snapshot.is_some());
    st.drift_input = "{".to_string();
    let run = compute_compliance(&st.drift_input, &st.tprm_input, &st.maturity_input);
    assert_eq!(st.apply_compliance(run), 1);
    assert!(st.drift_report.is_none());
    assert!(st.drift_current_snapshot.is_none());
    assert!(st.drift_error.is_some());
    assert!(st.tprm_report.is_some());
}

#[test]
fn attestation_exports_go_through_safe_mode() -> Result<(), Box<dyn std::error::Error>> {
    let secret = "Zq7Lm2Xa4Kp9";
    let mut input: RetestAttestationInput =
        serde_json::from_str(&sample_attestation_input_json(true))?;
    input.scope_summary = format!("Set-Cookie: sid={secret}");
    let checked = engine::safe_input(
        &serde_json::to_string(&input)?,
        "policy.err.attestation_json",
    )?;
    let att = build_retest_attestation(&checked)?;
    for out in [
        render_retest_attestation_markdown(&att)?,
        render_retest_attestation_html(&att)?,
    ] {
        assert!(!out.contains(secret), "{out}");
    }
    Ok(())
}

#[test]
fn scorecard_inputs_of_the_board_report_go_through_safe_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let secret = "Zq7Lm2Xa4Kp9";
    let mut input: MaturityScorecardInput = serde_json::from_str(&sample_maturity_input_json())?;
    input.organization = format!("Set-Cookie: sid={secret}");
    let run = compute_compliance("", "", &serde_json::to_string(&input)?);
    let mut st = Checks::default();
    assert_eq!(st.apply_compliance(run), 0);
    let card = st.maturity_scorecard.ok_or("no scorecard")?;
    assert!(!format!("{card:?}").contains(secret), "{card:?}");
    Ok(())
}

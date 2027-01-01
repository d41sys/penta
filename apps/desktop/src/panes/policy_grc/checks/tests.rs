//! Tests of the tools' engines.

use super::*;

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

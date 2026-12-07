use penta_core::export::{
    CvssV4Assessment, EnrichedFinding, csv_escape, default_cvss4_for_finding, default_cvss4_vector,
    export_findings_csv, export_findings_sarif_value, normalize_sarif_artifact_uri,
    validate_cvss4_vector,
};
use penta_core::{FindingEvidenceRecord, FindingRecord, FindingRetestRecord, FindingTriageRecord};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_finding(
    id: &str,
    title: &str,
    severity: &str,
    vuln_class: &str,
    asset_id: Option<&str>,
    summary: &str,
) -> FindingRecord {
    FindingRecord {
        id: id.to_string(),
        title: title.to_string(),
        severity: severity.to_string(),
        vuln_class: vuln_class.to_string(),
        status: "verified".to_string(),
        asset_id: asset_id.map(str::to_string),
        traffic_id: Some(10),
        summary: summary.to_string(),
        poc_script: None,
        created_at_ms: 1_700_000_000_000,
    }
}

fn sample_triage(
    finding_id: &str,
    fingerprint: &str,
    triage_status: &str,
    note: &str,
) -> FindingTriageRecord {
    FindingTriageRecord {
        finding_id: finding_id.to_string(),
        fingerprint: fingerprint.to_string(),
        poe_level: "L3".to_string(),
        triage_status: triage_status.to_string(),
        verification_note: note.to_string(),
        updated_at_ms: 1_700_000_000_500,
    }
}

#[test]
fn sarif_2_1_0_emits_taxonomies_relationships_taxa_metadata_rank_and_code_flows() -> TestResult {
    let f1 = EnrichedFinding {
        finding: sample_finding(
            "F-1",
            "SQL Injection in Search",
            "critical",
            "CWE-89",
            Some("endpoint:/api/invoices/102"),
            "Boolean differential confirmed on search query.",
        ),
        triage: Some(sample_triage(
            "F-1",
            "fp-sqli-1",
            "confirmed",
            "Verified with PoC",
        )),
        evidence: vec![
            FindingEvidenceRecord {
                id: 2,
                finding_id: "F-1".to_string(),
                traffic_id: 202,
                poe_level: "L3".to_string(),
                note: "Second differential response".to_string(),
                created_at_ms: 2_000,
            },
            FindingEvidenceRecord {
                id: 1,
                finding_id: "F-1".to_string(),
                traffic_id: 201,
                poe_level: "L2".to_string(),
                note: "Initial SQL error payload".to_string(),
                created_at_ms: 1_000,
            },
        ],
        cvss4: None,
        retests: vec![FindingRetestRecord {
            id: 5,
            finding_id: "F-1".to_string(),
            timestamp_ms: 3_000,
            verdict: "reproduced".to_string(),
            status_code: Some(500),
            summary: "Still injectable after partial filter".to_string(),
            evidence_blob_hash: None,
        }],
    };

    let f2 = EnrichedFinding {
        finding: sample_finding(
            "F-2",
            "SSRF on Webhook Fetch",
            "high",
            "CWE-918",
            Some("origin:https://app.example.com/login"),
            "Internal metadata reachable via webhook URL.",
        ),
        triage: Some(sample_triage(
            "F-2",
            "fp-ssrf-2",
            "confirmed",
            "Metadata 200 OK",
        )),
        evidence: Vec::new(),
        cvss4: None,
        retests: Vec::new(),
    };

    let sarif = export_findings_sarif_value(&[f1, f2]);

    // Top-level schema & version
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(sarif["version"], "2.1.0");

    let run = &sarif["runs"][0];

    // Automation details, invocations, semanticVersion (§3.14.17, §3.14.11, §3.19.9)
    assert_eq!(run["automationDetails"]["id"], "penta/security-assessment");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(
        run["tool"]["driver"]["semanticVersion"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(run["tool"]["driver"]["version"], env!("CARGO_PKG_VERSION"));

    // Taxonomies (§3.14.13)
    let taxonomies = run["taxonomies"].as_array().ok_or("missing taxonomies")?;
    assert_eq!(taxonomies.len(), 1);
    assert_eq!(taxonomies[0]["name"], "CWE");
    assert_eq!(taxonomies[0]["version"], "4.16");
    assert_eq!(taxonomies[0]["informationUri"], "https://cwe.mitre.org/");
    assert_eq!(taxonomies[0]["isComprehensive"], false);
    let taxa = taxonomies[0]["taxa"].as_array().ok_or("missing taxa")?;
    assert_eq!(taxa.len(), 2);
    assert_eq!(taxa[0]["id"], "CWE-89");
    assert_eq!(taxa[1]["id"], "CWE-918");

    // Rule relationships (§3.49.14)
    let rules = run["tool"]["driver"]["rules"]
        .as_array()
        .ok_or("missing rules")?;
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["relationships"][0]["target"]["id"], "CWE-89");
    assert_eq!(rules[0]["relationships"][0]["target"]["index"], 0);
    assert_eq!(
        rules[0]["relationships"][0]["target"]["toolComponent"]["name"],
        "CWE"
    );
    assert_eq!(
        rules[0]["relationships"][0]["target"]["toolComponent"]["index"],
        0
    );
    assert_eq!(rules[1]["relationships"][0]["target"]["id"], "CWE-918");
    assert_eq!(rules[1]["relationships"][0]["target"]["index"], 1);

    // Results: taxa (§3.27.20), rank (§3.27.29), RFC 3986 URIs (§3.4.3), codeFlows (§3.27.18)
    let results = run["results"].as_array().ok_or("missing results")?;
    assert_eq!(results.len(), 2);

    assert_eq!(results[0]["taxa"][0]["id"], "CWE-89");
    assert_eq!(results[0]["taxa"][0]["index"], 0);
    assert_eq!(results[0]["taxa"][0]["toolComponent"]["name"], "CWE");
    assert_eq!(results[0]["taxa"][0]["toolComponent"]["index"], 0);

    let rank0 = results[0]["rank"].as_f64().ok_or("missing rank[0]")?;
    let expected_rank0 =
        (default_cvss4_for_finding("CWE-89", "critical").score * 10.0).clamp(0.0, 100.0);
    assert!((rank0 - expected_rank0).abs() < 1e-6);
    assert!((0.0..=100.0).contains(&rank0));

    // Normalized RFC 3986 URIs
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "endpoints/api/invoices/102"
    );
    assert_eq!(
        results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "origins/app.example.com/login"
    );

    // Chronological codeFlows for finding with evidence & retests
    let code_flows = results[0]["codeFlows"]
        .as_array()
        .ok_or("missing codeFlows on finding with evidence/retests")?;
    assert_eq!(code_flows.len(), 1);
    let tf_locs = code_flows[0]["threadFlows"][0]["locations"]
        .as_array()
        .ok_or("missing threadFlows[0].locations")?;
    assert_eq!(tf_locs.len(), 3);
    assert_eq!(tf_locs[0]["executionOrder"], 1);
    assert_eq!(tf_locs[1]["executionOrder"], 2);
    assert_eq!(tf_locs[2]["executionOrder"], 3);
    assert!(
        tf_locs[0]["location"]["message"]["text"]
            .as_str()
            .is_some_and(|m| m.contains("#201") && m.contains("Initial SQL error"))
    );
    assert!(
        tf_locs[1]["location"]["message"]["text"]
            .as_str()
            .is_some_and(|m| m.contains("#202") && m.contains("Second differential"))
    );
    assert!(
        tf_locs[2]["location"]["message"]["text"]
            .as_str()
            .is_some_and(|m| m.contains("reproduced") && m.contains("HTTP 500"))
    );

    // Finding without evidence or retests omits codeFlows
    assert!(results[1].get("codeFlows").is_none());

    // Confirmed findings must NOT emit suppressions
    assert!(results[0].get("suppressions").is_none());
    assert!(results[1].get("suppressions").is_none());

    Ok(())
}

#[test]
fn sarif_2_1_0_emits_suppressions_for_triaged_non_alert_statuses() -> TestResult {
    let statuses = ["false_positive", "duplicate", "ignored", "wont_fix"];
    let mut findings = Vec::new();
    for (idx, status) in statuses.iter().enumerate() {
        findings.push(EnrichedFinding {
            finding: sample_finding(
                &format!("F-SUP-{idx}"),
                &format!("Suppressed Finding {idx}"),
                "medium",
                "CWE-79",
                Some(&format!("endpoint:/api/suppressed/{idx}")),
                "Triaged out by operator.",
            ),
            triage: Some(sample_triage(
                &format!("F-SUP-{idx}"),
                &format!("fp-sup-{idx}"),
                status,
                &format!("Operator marked {status}"),
            )),
            evidence: Vec::new(),
            cvss4: None,
            retests: Vec::new(),
        });
    }

    let sarif = export_findings_sarif_value(&findings);
    let results = sarif["runs"][0]["results"]
        .as_array()
        .ok_or("missing results")?;
    assert_eq!(results.len(), 4);

    for (idx, status) in statuses.iter().enumerate() {
        let suppressions = results[idx]["suppressions"]
            .as_array()
            .ok_or("missing suppressions array")?;
        assert_eq!(suppressions.len(), 1);
        assert_eq!(suppressions[0]["kind"], "external");
        assert_eq!(suppressions[0]["status"], "accepted");
        assert!(
            suppressions[0]["justification"]
                .as_str()
                .is_some_and(|j| j.contains(status))
        );
    }

    Ok(())
}

#[test]
fn sarif_2_1_0_deduplicates_case_insensitive_rules_and_keeps_max_security_severity() -> TestResult {
    let low_sqli = EnrichedFinding {
        finding: sample_finding(
            "F-LOW",
            "Lower-impact SQLi",
            "medium",
            "cwe-89",
            Some("endpoint:/api/report-low"),
            "Requires high privileges and attack requirements.",
        ),
        triage: Some(sample_triage("F-LOW", "fp-low", "confirmed", "")),
        evidence: Vec::new(),
        cvss4: None,
        retests: Vec::new(),
    }
    .with_cvss4_vector("CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N")?;

    let crit_sqli = EnrichedFinding {
        finding: sample_finding(
            "F-CRIT",
            "Critical SQLi",
            "critical",
            "CWE-89",
            Some("endpoint:/api/orders-crit"),
            "Unauthenticated full DB compromise.",
        ),
        triage: Some(sample_triage("F-CRIT", "fp-crit", "confirmed", "")),
        evidence: Vec::new(),
        cvss4: None,
        retests: Vec::new(),
    }
    .with_cvss4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")?;

    let sarif = export_findings_sarif_value(&[low_sqli, crit_sqli]);
    let run = &sarif["runs"][0];
    let rules = run["tool"]["driver"]["rules"]
        .as_array()
        .ok_or("missing rules")?;
    assert_eq!(
        rules.len(),
        1,
        "cwe-89 and CWE-89 must collapse into 1 rule"
    );
    assert_eq!(rules[0]["id"], "CWE-89");
    assert_eq!(
        rules[0]["properties"]["security-severity"], "9.3",
        "rule security-severity must reflect max CVSS score across all findings"
    );
    assert_eq!(rules[0]["defaultConfiguration"]["level"], "error");

    let taxa = run["taxonomies"][0]["taxa"]
        .as_array()
        .ok_or("missing taxa")?;
    assert_eq!(taxa.len(), 1, "CWE-89 taxon must not be duplicated");
    assert_eq!(taxa[0]["id"], "CWE-89");

    let results = run["results"].as_array().ok_or("missing results")?;
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["ruleId"], "CWE-89");
    assert_eq!(results[0]["ruleIndex"], 0);
    assert_eq!(results[1]["ruleId"], "CWE-89");
    assert_eq!(results[1]["ruleIndex"], 0);

    Ok(())
}

#[test]
fn sarif_artifact_uri_normalizer_enforces_rfc_3986_relative_uris() {
    assert_eq!(normalize_sarif_artifact_uri(None), "workspace");
    assert_eq!(normalize_sarif_artifact_uri(Some("   ")), "workspace");
    assert_eq!(
        normalize_sarif_artifact_uri(Some("endpoint:/api/invoices/102")),
        "endpoints/api/invoices/102"
    );
    assert_eq!(
        normalize_sarif_artifact_uri(Some("origin:https://app.example.com/login")),
        "origins/app.example.com/login"
    );
    assert_eq!(
        normalize_sarif_artifact_uri(Some("origin:http://127.0.0.1:8080/v1/my file?a=1")),
        "origins/127.0.0.1%3A8080/v1/my%20file%3Fa%3D1"
    );
    assert_eq!(
        normalize_sarif_artifact_uri(Some("src/handlers/auth.rs")),
        "src/handlers/auth.rs"
    );

    let tricky_inputs = [
        "endpoint:/api/users/john doe",
        "origin:https://api.lab.local:8443/v2/items",
        "service:redis:6379",
        "custom:weird scheme/path with spaces",
        "https://app.example.com/a/../b#frag",
    ];
    for raw in tricky_inputs {
        let uri = normalize_sarif_artifact_uri(Some(raw));
        assert!(!uri.is_empty(), "empty URI for {raw}");
        assert!(
            !uri.contains(':'),
            "unescaped colon in relative URI '{uri}' from '{raw}'"
        );
        assert!(
            !uri.contains(' '),
            "unescaped space in relative URI '{uri}' from '{raw}'"
        );
        assert!(
            !uri.starts_with('/'),
            "leading slash in relative URI '{uri}' from '{raw}'"
        );
        assert!(
            !uri.contains("://"),
            "scheme emitted in relative URI '{uri}' from '{raw}'"
        );
    }
}

#[test]
fn cvss4_default_vectors_cover_all_major_owasp_cwes_and_validate_strictly() -> TestResult {
    let required_cwes = [
        "CWE-89", "CWE-798", "CWE-347", "CWE-918", "CWE-639", "CWE-79", "CWE-78", "CWE-22",
        "CWE-287", "CWE-362", "CWE-502", "CWE-611", "CWE-94", "CWE-77", "CWE-200",
    ];

    for cwe in required_cwes {
        let vec_str = default_cvss4_vector(cwe, "low");
        // Verify CWE gets a dedicated vector (not the generic low fallback)
        let low_fallback = default_cvss4_vector("UNMAPPED-CLASS", "low");
        assert_ne!(
            vec_str, low_fallback,
            "{cwe} fell back to generic severity vector instead of dedicated CWE vector"
        );
        let validated: CvssV4Assessment = validate_cvss4_vector(vec_str)?;
        assert!(
            validated.score > 0.0 && validated.score <= 10.0,
            "{cwe} score out of range: {}",
            validated.score
        );
        assert_eq!(validated.nomenclature, "CVSS-B");
        let default_scored = default_cvss4_for_finding(cwe, "low");
        assert_eq!(default_scored, validated);
    }

    Ok(())
}

#[test]
fn validate_cvss4_vector_verifies_nomenclature_and_rejects_malformed_vectors() -> TestResult {
    // CVSS-B (Base only)
    let b =
        validate_cvss4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")?;
    assert_eq!(b.nomenclature, "CVSS-B");
    assert_eq!(b.score, 9.3);
    assert_eq!(b.severity, "critical");

    // CVSS-BT (Base + Threat)
    let bt = validate_cvss4_vector(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P",
    )?;
    assert_eq!(bt.nomenclature, "CVSS-BT");
    assert!(bt.score < b.score);

    // CVSS-BE (Base + Environmental)
    let be = validate_cvss4_vector(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:H/MAV:L",
    )?;
    assert_eq!(be.nomenclature, "CVSS-BE");

    // CVSS-BTE (Base + Threat + Environmental)
    let bte = validate_cvss4_vector(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/CR:L/IR:L/AR:L",
    )?;
    assert_eq!(bte.nomenclature, "CVSS-BTE");

    // Reject invalid prefix
    assert!(
        validate_cvss4_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").is_err(),
        "must reject CVSS:3.1 prefix"
    );
    assert!(
        validate_cvss4_vector("cvss:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
            .is_err(),
        "must reject lowercase prefix"
    );

    // Reject missing mandatory Base metric (SA missing)
    assert!(
        validate_cvss4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N")
            .is_err(),
        "must reject missing mandatory base metric SA"
    );

    // Reject duplicate metric (Base and Threat)
    assert!(
        validate_cvss4_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AV:L"
        )
        .is_err(),
        "must reject duplicate metric AV"
    );
    assert!(
        validate_cvss4_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/E:U"
        )
        .is_err(),
        "must reject duplicate threat metric E"
    );

    // Threat metric set to Not Defined (E:X) remains CVSS-B per FIRST §1.3
    let bx = validate_cvss4_vector(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X",
    )?;
    assert_eq!(bx.nomenclature, "CVSS-B");
    assert_eq!(bx.score, b.score);

    // Reject invalid metric value
    assert!(
        validate_cvss4_vector("CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
            .is_err(),
        "must reject invalid metric value AV:Z"
    );

    // Reject trailing slash / empty segment
    assert!(
        validate_cvss4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/")
            .is_err(),
        "must reject trailing slash"
    );

    Ok(())
}

#[test]
fn csv_escape_and_export_neutralize_owasp_cwe_1236_formula_injection() {
    let formula_payloads = [
        "=HYPERLINK(\"http://evil.example\",\"click\")",
        "+cmd|' /C calc'!A0",
        "-2+3",
        "@SUM(1+1)*cmd",
        "\t=1+1",
        "\r=1+1",
        "  =1+1",
        "   +2+3",
        " -1+1",
    ];

    for payload in formula_payloads {
        let escaped = csv_escape(payload);
        assert!(
            escaped.starts_with("\"'"),
            "formula payload {payload:?} was not neutralized with leading single quote inside RFC 4180 quotes: got {escaped:?}"
        );
        assert!(
            escaped.ends_with('"'),
            "neutralized payload {payload:?} must end with closing quote: got {escaped:?}"
        );
    }

    // Plain negative numbers and benign text must NOT be corrupted
    assert_eq!(csv_escape("-42"), "-42");
    assert_eq!(csv_escape("-3.14"), "-3.14");
    assert_eq!(csv_escape("IDOR on Invoice API"), "IDOR on Invoice API");
    assert_eq!(csv_escape("hello, world"), "\"hello, world\"");

    // End-to-end export_findings_csv neutralization check
    let finding = EnrichedFinding {
        finding: sample_finding(
            "F-CSV-1",
            "=HYPERLINK(\"http://evil\",\"Click\")",
            "high",
            "CWE-1236",
            Some("+cmd|' /C calc'!A0"),
            "@SUM(1+1)*cmd",
        ),
        triage: Some(sample_triage("F-CSV-1", "-2+3", "confirmed", "")),
        evidence: Vec::new(),
        cvss4: None,
        retests: Vec::new(),
    };

    let csv = export_findings_csv(&[finding]);
    assert!(csv.contains("\"'=HYPERLINK(\"\"http://evil\"\",\"\"Click\"\")\""));
    assert!(csv.contains("\"'+cmd|' /C calc'!A0\""));
    assert!(csv.contains("\"'@SUM(1+1)*cmd\""));
    assert!(csv.contains("\"'-2+3\""));
    // Verify no raw un-neutralized cell starts directly after a comma with a formula trigger
    for line in csv.lines().skip(1) {
        assert!(!line.contains(",="));
        assert!(!line.contains(",+"));
        assert!(!line.contains(",@"));
        assert!(!line.contains(",-2+3"));
    }

    // Validate JSON round-trip of SARIF still works for non-CWE / unclassified findings
    let unclassified = EnrichedFinding {
        finding: sample_finding(
            "F-UNCL",
            "Custom Business Logic Flaw",
            "low",
            "",
            Some("origin:http://[::1]:8080/café/path"),
            "Non-CWE finding should not emit dangling CWE taxa or relationships.",
        ),
        triage: None,
        evidence: Vec::new(),
        cvss4: None,
        retests: vec![FindingRetestRecord {
            id: 9,
            finding_id: "F-UNCL".to_string(),
            timestamp_ms: 4_000,
            verdict: "fixed".to_string(),
            status_code: Some(403),
            summary: "Blocked after fix".to_string(),
            evidence_blob_hash: None,
        }],
    };
    let sarif: Value = export_findings_sarif_value(&[unclassified]);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"],
        "PENTA-UNCLASSIFIED"
    );
    assert!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]
            .get("relationships")
            .is_none()
    );
    assert!(sarif["runs"][0]["results"][0].get("taxa").is_none());
    assert_eq!(
        sarif["runs"][0]["taxonomies"][0]["taxa"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "origins/%5B%3A%3A1%5D%3A8080/caf%C3%A9/path"
    );
    assert_eq!(
        sarif["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
}

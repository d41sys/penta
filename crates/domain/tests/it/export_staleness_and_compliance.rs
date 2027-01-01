use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use domain::export::{
    ComplianceControlRow, ComplianceFramework, ComplianceMatrix, DEFAULT_STALE_AFTER_DAYS,
    EnrichedFinding, ExportRedactionGate, ExportRedactor, FrameworkSummary, StalenessStatus,
    build_compliance_matrix, compute_finding_staleness, export_compliance_matrix_html,
    export_compliance_matrix_json, export_compliance_matrix_markdown, export_findings_markdown,
};
use domain::{CoverageEntryRecord, FindingRecord, FindingRetestRecord};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DAY_MS: i64 = 86_400_000;
const BASE_NOW_MS: i64 = 1_750_000_000_000;

fn mk_finding(
    id: &str,
    title: &str,
    severity: &str,
    vuln_class: &str,
    status: &str,
    created_at_ms: i64,
    summary: &str,
) -> FindingRecord {
    FindingRecord {
        id: id.to_string(),
        title: title.to_string(),
        severity: severity.to_string(),
        vuln_class: vuln_class.to_string(),
        status: status.to_string(),
        asset_id: Some(format!("endpoint:/api/items/{id}")),
        traffic_id: Some(10),
        summary: summary.to_string(),
        poc_script: None,
        created_at_ms,
    }
}

fn mk_retest(id: i64, finding_id: &str, timestamp_ms: i64, verdict: &str) -> FindingRetestRecord {
    FindingRetestRecord {
        id,
        finding_id: finding_id.to_string(),
        timestamp_ms,
        verdict: verdict.to_string(),
        status_code: Some(200),
        summary: format!("Retest verdict: {verdict}"),
        evidence_blob_hash: None,
        given_by: String::new(),
    }
}

fn mk_coverage(
    id: &str,
    surface: &str,
    risk_area: &str,
    outcome: &str,
    evidence: &str,
    reason: &str,
) -> CoverageEntryRecord {
    CoverageEntryRecord {
        id: id.to_string(),
        surface: surface.to_string(),
        risk_area: risk_area.to_string(),
        outcome: outcome.to_string(),
        evidence: evidence.to_string(),
        reason: reason.to_string(),
        updated_at_ms: BASE_NOW_MS - DAY_MS,
    }
}

#[test]
fn staleness_classification_covers_fresh_aging_stale_unverified_and_retest_precedence() {
    assert_eq!(DEFAULT_STALE_AFTER_DAYS, 30);

    // 1. Fresh via newest reproduced retest (5d <= 15d), overriding an older 45d retest and
    //    ignoring a newer inconclusive retest and another finding's retest.
    let f_fresh = mk_finding(
        "F-FRESH",
        "Fresh SQLi",
        "critical",
        "CWE-89",
        "verified",
        BASE_NOW_MS - 60 * DAY_MS,
        "Verified SQLi",
    );
    let retests = vec![
        mk_retest(1, "F-FRESH", BASE_NOW_MS - 45 * DAY_MS, "still_vulnerable"),
        mk_retest(2, "F-FRESH", BASE_NOW_MS - 5 * DAY_MS, "still_vulnerable"),
        mk_retest(3, "F-FRESH", BASE_NOW_MS - DAY_MS, "inconclusive"),
        mk_retest(4, "F-OTHER", BASE_NOW_MS, "verified"),
    ];
    let s_fresh = compute_finding_staleness(&f_fresh, &retests, BASE_NOW_MS, 30);
    assert_eq!(s_fresh.status, StalenessStatus::Fresh);
    assert_eq!(s_fresh.age_days, Some(5));
    assert_eq!(s_fresh.last_verified_at_ms, Some(BASE_NOW_MS - 5 * DAY_MS));
    assert_eq!(s_fresh.stale_after_days, 30);

    // 2. Boundary: exactly stale_after_days / 2 (15d) -> Fresh; 16d -> Aging; 30d -> Aging; 31d -> Stale.
    let f_boundary = mk_finding(
        "F-BND",
        "Boundary Finding",
        "high",
        "CWE-639",
        "verified",
        BASE_NOW_MS - 15 * DAY_MS,
        "Verified boundary test",
    );
    assert_eq!(
        compute_finding_staleness(&f_boundary, &[], BASE_NOW_MS, 30).status,
        StalenessStatus::Fresh
    );

    let f_16d = mk_finding(
        "F-16D",
        "16-day Finding",
        "high",
        "CWE-639",
        "verified",
        BASE_NOW_MS - 16 * DAY_MS,
        "Aging at 16d",
    );
    let s_16d = compute_finding_staleness(&f_16d, &[], BASE_NOW_MS, 30);
    assert_eq!(s_16d.status, StalenessStatus::Aging);
    assert_eq!(s_16d.age_days, Some(16));

    let f_30d = mk_finding(
        "F-30D",
        "30-day Finding",
        "high",
        "CWE-639",
        "verified",
        BASE_NOW_MS - 30 * DAY_MS,
        "Aging at 30d",
    );
    let s_30d = compute_finding_staleness(&f_30d, &[], BASE_NOW_MS, 30);
    assert_eq!(s_30d.status, StalenessStatus::Aging);
    assert_eq!(s_30d.age_days, Some(30));

    let f_31d = mk_finding(
        "F-31D",
        "31-day Finding",
        "high",
        "CWE-639",
        "verified",
        BASE_NOW_MS - 31 * DAY_MS,
        "Stale at 31d",
    );
    let s_31d = compute_finding_staleness(&f_31d, &[], BASE_NOW_MS, 30);
    assert_eq!(s_31d.status, StalenessStatus::Stale);
    assert_eq!(s_31d.age_days, Some(31));

    // 3. Unverified candidate with no verified/reproduced retests (even with inconclusive retest).
    let f_unverified = mk_finding(
        "F-UNV",
        "Candidate SSRF",
        "medium",
        "CWE-918",
        "candidate",
        BASE_NOW_MS - 2 * DAY_MS,
        "Unverified candidate",
    );
    let inc_retests = vec![mk_retest(9, "F-UNV", BASE_NOW_MS - DAY_MS, "inconclusive")];
    let s_unv = compute_finding_staleness(&f_unverified, &inc_retests, BASE_NOW_MS, 30);
    assert_eq!(s_unv.status, StalenessStatus::Unverified);
    assert_eq!(s_unv.age_days, None);
    assert_eq!(s_unv.last_verified_at_ms, None);

    // 4. Verified verdict retest upgrades a candidate finding into a dated staleness state.
    let ver_retests = vec![mk_retest(
        10,
        "F-UNV",
        BASE_NOW_MS - 20 * DAY_MS,
        "verified",
    )];
    let s_now_aging = compute_finding_staleness(&f_unverified, &ver_retests, BASE_NOW_MS, 30);
    assert_eq!(s_now_aging.status, StalenessStatus::Aging);
    assert_eq!(s_now_aging.age_days, Some(20));

    // 5. Clock skew (retest timestamp slightly in the future) clamps safely to 0d Fresh.
    let future_retests = vec![mk_retest(
        11,
        "F-UNV",
        BASE_NOW_MS + 5_000,
        "still_vulnerable",
    )];
    let s_future = compute_finding_staleness(&f_unverified, &future_retests, BASE_NOW_MS, 30);
    assert_eq!(s_future.status, StalenessStatus::Fresh);
    assert_eq!(s_future.age_days, Some(0));
}

#[test]
fn compliance_matrix_html_enforces_strict_escaping_offline_zero_external_urls_and_redaction_gate()
-> TestResult {
    let vault_secret_owned = ["vlt_", "c0mpl1ance", "/tok+en=", "4411"].concat();
    let vault_secret = vault_secret_owned.as_str();
    let vault_b64 = STANDARD.encode(vault_secret.as_bytes());
    let aws_key = ["AK", "IA", "M9Q2", "W8K7", "P4X1", "Z6R3"].concat();
    let gh_pat = [
        "gh", "p_", "b9K2mP", "7xQ4vR", "8wN1zB", "6cT3yF", "5hJ0dL", "9sE2uW",
    ]
    .concat();
    let jwt = [
        "eyJ",
        "hbGciOiJI",
        "UzI1NiIs",
        "InR5cCI6",
        "IkpXVCJ9.",
        "eyJ",
        "zdWIiOiI5",
        "ODc2NTQz",
        "MjEwIn0.",
        "SflKxwRJ",
        "SMeKKF2Q",
        "T4fwpMeJ",
        "f36POk6y",
        "JV_adQss",
        "w5c",
    ]
    .concat();
    let pan = format!("4111{}", "111111111111");
    let ssn = format!("{}-{}-{}", "123", "45", "6789");
    let iban = format!("DE89{}", "370400440532013000");

    // 1. Verify hostile coverage entries flow through build_compliance_matrix safely
    let hostile_cov = vec![mk_coverage(
        "cov-hostile",
        "/admin",
        "WSTG-<script>alert('xss')</script>",
        "needs_followup",
        &format!("note with {vault_secret} and <img src=x onerror=alert(1)>"),
        &format!("reason with {aws_key} {ssn}"),
    )];
    let built = build_compliance_matrix(&[], &hostile_cov, BASE_NOW_MS);
    assert_eq!(built.controls.len(), 1);
    assert_eq!(built.controls[0].framework, ComplianceFramework::OwaspWstg);

    // 2. Also construct a maximally hostile ComplianceMatrix carrying XSS payloads + secrets/PII
    let hostile_matrix = ComplianceMatrix {
        generated_at_ms: BASE_NOW_MS,
        frameworks: vec![
            FrameworkSummary {
                framework: ComplianceFramework::MitreAttack,
                total_controls: 1,
                covered_controls: 1,
                open_findings: 1,
                coverage_pct: 100.0,
            },
            FrameworkSummary {
                framework: ComplianceFramework::OwaspWstg,
                total_controls: 1,
                covered_controls: 0,
                open_findings: 0,
                coverage_pct: 0.0,
            },
            FrameworkSummary {
                framework: ComplianceFramework::OwaspAsvs,
                total_controls: 1,
                covered_controls: 1,
                open_findings: 1,
                coverage_pct: 100.0,
            },
            FrameworkSummary {
                framework: ComplianceFramework::Cwe,
                total_controls: 1,
                covered_controls: 1,
                open_findings: 1,
                coverage_pct: 100.0,
            },
        ],
        controls: vec![
            ComplianceControlRow {
                framework: ComplianceFramework::MitreAttack,
                control_id: format!("T1190 <script>alert(1)</script> {vault_secret} {aws_key}"),
                reported: 1,
                no_issue_found: 0,
                ruled_out: 0,
                not_applicable: 0,
                needs_followup: 0,
                open_findings: 1,
                max_severity: Some(format!("critical\" onclick=\"evil() {gh_pat}")),
                covered: true,
            },
            ComplianceControlRow {
                framework: ComplianceFramework::OwaspWstg,
                control_id: format!("WSTG-<img src=x onerror=alert(1)> {vault_b64} {pan}"),
                reported: 0,
                no_issue_found: 0,
                ruled_out: 0,
                not_applicable: 0,
                needs_followup: 1,
                open_findings: 0,
                max_severity: None,
                covered: false,
            },
            ComplianceControlRow {
                framework: ComplianceFramework::OwaspAsvs,
                control_id: format!("ASVS-4.2.1 {jwt} {ssn}"),
                reported: 1,
                no_issue_found: 0,
                ruled_out: 0,
                not_applicable: 0,
                needs_followup: 0,
                open_findings: 1,
                max_severity: Some("high".to_string()),
                covered: true,
            },
            ComplianceControlRow {
                framework: ComplianceFramework::Cwe,
                control_id: format!("CWE-798 {iban} | pipe\nnewline"),
                reported: 1,
                no_issue_found: 0,
                ruled_out: 0,
                not_applicable: 0,
                needs_followup: 0,
                open_findings: 1,
                max_severity: Some("critical".to_string()),
                covered: true,
            },
        ],
    };

    let known_secrets = vec![vault_secret.to_string()];
    let hostile_ws = format!("ws-<script>alert('ws')</script>-{vault_secret}");

    let json_out = export_compliance_matrix_json(&hostile_matrix, &known_secrets);
    let md_out = export_compliance_matrix_markdown(&hostile_matrix, &known_secrets);
    let html_out = export_compliance_matrix_html(&hostile_ws, &hostile_matrix, &known_secrets);
    let built_html_out = export_compliance_matrix_html(&hostile_ws, &built, &known_secrets);

    // JSON must still parse cleanly after redaction
    let parsed_json: Value = serde_json::from_str(&json_out)?;
    assert_eq!(parsed_json["schema"], "penta.compliance_matrix.v1");

    let forbidden_secrets = [
        vault_secret,
        vault_b64.as_str(),
        aws_key.as_str(),
        gh_pat.as_str(),
        jwt.as_str(),
        pan.as_str(),
        ssn.as_str(),
        iban.as_str(),
    ];

    let gate = ExportRedactionGate::with_known_secrets(known_secrets);
    for (label, rendered) in [
        ("json", &json_out),
        ("markdown", &md_out),
        ("html", &html_out),
        ("built_html", &built_html_out),
    ] {
        for secret in &forbidden_secrets {
            assert!(
                !rendered.contains(secret),
                "secret '{secret}' leaked into compliance matrix {label} export"
            );
        }
        let (re_scrubbed, delta) = gate.redact(rendered);
        assert_eq!(
            delta, 0,
            "{label} export was not cleanly redacted in first pass"
        );
        assert_eq!(re_scrubbed, *rendered, "{label} redaction not idempotent");
    }

    // Strict HTML escaping and 100% offline checks
    for html in [&html_out, &built_html_out] {
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"), "raw <script tag in HTML output");
        assert!(!lower.contains("<img"), "raw <img tag in HTML output");
        assert!(
            !lower.contains("<link"),
            "external <link tag in HTML output"
        );
        assert!(!lower.contains("@import"), "CSS @import in HTML output");
        assert!(!lower.contains("url("), "CSS url() in HTML output");
        assert!(!lower.contains("http://"), "http:// URL in HTML output");
        assert!(!lower.contains("https://"), "https:// URL in HTML output");
        assert!(
            html.contains("&lt;script&gt;"),
            "hostile script payload must be HTML-escaped"
        );
    }
    assert!(html_out.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html_out.contains("&quot; ONCLICK=&quot;"));
    assert!(!html_out.to_ascii_lowercase().contains("\" onclick="));
    assert!(html_out.contains("[REDACTED:VAULT-SECRET]"));
    assert!(html_out.contains("[REDACTED:SEC-AWS-ACCESS-KEY]"));
    assert!(html_out.contains("[REDACTED:PII-PAYMENT-CARD]"));
    assert!(html_out.contains("[REDACTED:PII-US-SSN]"));
    assert!(html_out.contains("[REDACTED:PII-IBAN]"));

    Ok(())
}

#[test]
fn a_redacted_har_holds_no_session_header_value() {
    // The redactor finds nothing by pattern: the header's name alone has to do it.
    let keep = |text: &str| text.to_string();
    let record = domain::TrafficRecord {
        request_body_missing: false,
        id: 1,
        timestamp_ms: 1,
        method: "GET".into(),
        host: "shop.test".into(),
        path: "/".into(),
        status_code: 200,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: r#"{"Cookie":"sid=plain-req-7Qm2","Accept":"text/html"}"#.into(),
        response_headers_json: r#"{"Set-Cookie":"sid=plain-resp-7Qm2; Path=/"}"#.into(),
        scheme: domain::TrafficScheme::Https,
        tool: domain::TrafficTool::Proxy,
        http_version: String::new(),
        state: domain::TrafficState::Complete,
        state_reason: String::new(),
    };
    let (har, _) = domain::export_traffic_har_redacted(&[record], None, &keep, |_, _| None);
    let text = har.to_string();
    assert!(!text.contains("plain-req-7Qm2"), "{text}");
    assert!(!text.contains("plain-resp-7Qm2"), "{text}");
    assert!(text.contains("text/html"), "{text}");
}

#[test]
fn a_redacted_har_masks_every_header_that_carries_a_credential() {
    let keep = |text: &str| text.to_string();
    let record = domain::TrafficRecord {
        request_body_missing: false,
        id: 1,
        timestamp_ms: 1,
        method: "GET".into(),
        host: "shop.test".into(),
        path: "/".into(),
        status_code: 200,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: r#"{"apikey":"opaque-a-7Qm2","X-Access-Token":"opaque-b-7Qm2"}"#
            .into(),
        response_headers_json: "{}".into(),
        scheme: domain::TrafficScheme::Https,
        tool: domain::TrafficTool::Proxy,
        http_version: String::new(),
        state: domain::TrafficState::Complete,
        state_reason: String::new(),
    };
    let (har, _) = domain::export_traffic_har_redacted(&[record], None, &keep, |_, _| None);
    let text = har.to_string();
    assert!(!text.contains("opaque-a-7Qm2"), "{text}");
    assert!(!text.contains("opaque-b-7Qm2"), "{text}");
}

#[test]
fn a_markdown_report_loads_nothing_and_links_nothing_a_target_wrote() -> TestResult {
    let mut finding = mk_finding(
        "F-MD",
        "![t](http://evil.test/t.png)",
        "high",
        "CWE-79",
        "candidate",
        1,
        "![s](http://evil.test/s.png)\n<img src=//evil.test/h.png> see http://evil.test/x\n~~~",
    );
    finding.poc_script = Some("echo\n```\n![p](http://evil.test/p.png)".into());
    let mut retest = mk_retest(1, "F-MD", 1, "still_vulnerable");
    retest.summary = "[r](http://evil.test/r)".into();
    let md = export_findings_markdown(&[EnrichedFinding {
        verdict: Default::default(),
        screenshots: Vec::new(),
        finding,
        triage: None,
        evidence: Vec::new(),
        cvss4: None,
        retests: vec![retest],
    }]);

    // The proof of concept's own backticks close nothing.
    let (before, rest) = md.split_once("````bash\n").ok_or("no longer fence")?;
    let (poc, after) = rest.split_once("\n````\n").ok_or("fence not closed")?;
    assert!(poc.contains("![p]("), "{poc}");
    for text in [before, after] {
        // What is left outside code spans.
        let live_text: String = text
            .lines()
            .flat_map(|line| line.split('`').step_by(2).chain(["\n"]))
            .collect();
        for live in ["![t](", "![s](", "<img", "[r](", "\n~~~", "http://"] {
            let found = live_text
                .match_indices(live)
                .any(|(at, _)| !live_text[..at].ends_with('\\'));
            assert!(!found, "{live:?} in {text}");
        }
    }
    assert!(before.contains("`http://evil.test/x`"), "{before}");
    assert!(before.contains("\\<img"), "{before}");
    Ok(())
}

//! Integration tests for `penta_core::triage` (`W14` vuln management & bug bounty triage):
//! - HackerOne, Bugcrowd, and SARIF 2.1.0 intake parsing & bounds
//! - Malformed, oversized, and NaN/Inf/out-of-range EPSS rejection
//! - Deterministic CISA KEV + FIRST EPSS priority scoring & queue sorting
//! - SLA staleness classification (`OnTrack`, `DueSoon`, `Breached`, `Stale`)
//! - Adversarial SSRF, XSS, and OWASP CWE-1236 CSV-injection neutralization

use penta_core::triage::{
    EpssScore, ExposureFactor, IntakeSource, MAX_INTAKE_ITEMS, MAX_INTAKE_JSON_BYTES, PriorityTier,
    SlaPolicy, SlaStatus, TriageError, TriageFinding, TriageSeverity, build_triage_queue,
    compute_triage_priority, escape_html, evaluate_sla_staleness, export_triage_queue_csv,
    export_triage_queue_html, export_triage_queue_markdown, parse_bugcrowd_json,
    parse_hackerone_json, parse_intake_json, parse_sarif_json, sanitize_csv_cell,
    sanitize_markdown_cell, validate_safe_reference_url,
};

#[test]
fn parses_hackerone_flat_and_jsonapi_reports() -> Result<(), Box<dyn std::error::Error>> {
    let flat_json = r#"{
        "id": "H1-991042",
        "title": "SSRF in webhook tester endpoint",
        "vulnerability_information": "Supplying an internal URL allows reading AWS metadata.",
        "severity_rating": "high",
        "cwe": "CWE-918",
        "cve_ids": ["CVE-2025-12345"],
        "reporter": "alice_sec",
        "program": "acme-cloud",
        "submitted_at": "2026-01-10T12:00:00Z",
        "updated_at": "2026-01-12T12:00:00Z",
        "target_url": "https://api.example.com/v1/webhooks",
        "in_kev": true,
        "epss_score": 0.92,
        "exposure": "external_internet"
    }"#;

    let findings = parse_intake_json(None, flat_json)?;
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.source, IntakeSource::HackerOne);
    assert_eq!(f.id, "H1-991042");
    assert_eq!(f.severity, TriageSeverity::High);
    assert_eq!(f.cwe_ids, vec!["CWE-918"]);
    assert_eq!(f.cve_ids, vec!["CVE-2025-12345"]);
    assert_eq!(f.reporter.as_deref(), Some("alice_sec"));
    assert_eq!(f.program.as_deref(), Some("acme-cloud"));
    assert_eq!(
        f.target_url.as_deref(),
        Some("https://api.example.com/v1/webhooks")
    );
    assert!(f.in_kev);
    assert_eq!(f.epss_score, Some(0.92));
    assert_eq!(f.exposure, ExposureFactor::ExternalInternet);
    assert!(f.submitted_at_epoch_secs.is_some());

    let jsonapi = r#"{
        "data": {
            "id": "44210",
            "type": "report",
            "attributes": {
                "title": "JWT signature bypass",
                "vulnerability_information": "alg=none accepted on /admin",
                "severity_rating": "critical",
                "created_at": 1767225600
            },
            "relationships": {
                "weakness": { "data": { "attributes": { "external_id": "CWE-347" } } },
                "reporter": { "data": { "attributes": { "username": "bob_hunter" } } },
                "program": { "data": { "attributes": { "handle": "acme" } } },
                "structured_scope": { "data": { "attributes": { "asset_identifier": "https://auth.example.com" } } }
            }
        }
    }"#;

    let parsed = parse_hackerone_json(jsonapi)?;
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id, "44210");
    assert_eq!(parsed[0].severity, TriageSeverity::Critical);
    assert_eq!(parsed[0].cwe_ids, vec!["CWE-347"]);
    assert_eq!(parsed[0].reporter.as_deref(), Some("bob_hunter"));
    assert_eq!(
        parsed[0].target_url.as_deref(),
        Some("https://auth.example.com")
    );
    Ok(())
}

#[test]
fn parses_bugcrowd_submissions_p1_through_p5() -> Result<(), Box<dyn std::error::Error>> {
    let payload = r#"{
        "submissions": [
            {
                "uuid": "bc-001",
                "title": "SQL Injection on search",
                "description": "Unparameterized ORDER BY clause.",
                "priority": "P1",
                "vrt_id": "server_security_misconfiguration.sql_injection",
                "cwe": "CWE-89",
                "cve_ids": ["cve-2024-9999"],
                "submitted_at": "2026-02-01T00:00:00Z",
                "target": "https://shop.example.org/search",
                "researcher": "carol"
            },
            {
                "uuid": "bc-005",
                "title": "Server banner version disclosure",
                "description": "Minor header disclosure.",
                "priority": 5,
                "submitted_at": 1770000000
            }
        ]
    }"#;

    let items = parse_intake_json(None, payload)?;
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].source, IntakeSource::Bugcrowd);
    assert_eq!(items[0].severity, TriageSeverity::Critical);
    assert!(items[0].cwe_ids.contains(&"CWE-89".to_string()));
    assert!(
        items[0]
            .cwe_ids
            .contains(&"server_security_misconfiguration.sql_injection".to_string())
    );
    assert_eq!(items[0].cve_ids, vec!["CVE-2024-9999"]);
    assert_eq!(items[1].severity, TriageSeverity::Info);

    // Explicit parser also succeeds
    let explicit = parse_bugcrowd_json(payload)?;
    assert_eq!(explicit, items);
    Ok(())
}

#[test]
fn parses_sarif_2_1_0_results_with_rule_metadata_and_tags() -> Result<(), Box<dyn std::error::Error>>
{
    let sarif = r#"{
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "opengrep",
                        "rules": [
                            {
                                "id": "rust.sql.tainted-query",
                                "shortDescription": { "text": "Dynamic SQL formatting" },
                                "helpUri": "https://owasp.org/www-community/attacks/SQL_Injection",
                                "properties": {
                                    "tags": ["external/cwe/cwe-89", "security"],
                                    "security-severity": "9.1"
                                }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "rust.sql.tainted-query",
                        "level": "error",
                        "message": { "text": "Untrusted query parameter flows into format! SQL" },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": "src/db/orders.rs" },
                                    "region": { "startLine": 88 }
                                }
                            }
                        ],
                        "properties": {
                            "cve": "CVE-2025-54321",
                            "epss": 0.77,
                            "in_kev": false
                        }
                    }
                ]
            }
        ]
    }"#;

    let items = parse_intake_json(None, sarif)?;
    assert_eq!(items.len(), 1);
    let f = &items[0];
    assert_eq!(f.source, IntakeSource::Sarif);
    assert_eq!(f.severity, TriageSeverity::Critical);
    assert_eq!(f.cwe_ids, vec!["CWE-89"]);
    assert_eq!(f.cve_ids, vec!["CVE-2025-54321"]);
    assert_eq!(f.reporter.as_deref(), Some("opengrep"));
    assert!(f.description.contains("src/db/orders.rs:88"));
    assert_eq!(
        f.reference_urls,
        vec!["https://owasp.org/www-community/attacks/SQL_Injection"]
    );
    assert_eq!(f.epss_score, Some(0.77));

    let explicit = parse_sarif_json(sarif)?;
    assert_eq!(explicit, items);
    Ok(())
}

#[test]
fn rejects_malformed_oversized_missing_fields_and_invalid_epss() {
    // Oversized JSON payload
    let oversized = " ".repeat(MAX_INTAKE_JSON_BYTES + 1);
    assert!(matches!(
        parse_intake_json(None, &oversized),
        Err(TriageError::InputTooLarge { .. })
    ));

    // Empty input
    assert!(matches!(
        parse_intake_json(None, "   "),
        Err(TriageError::EmptyInput)
    ));

    // Invalid JSON
    assert!(matches!(
        parse_intake_json(None, "{not-json"),
        Err(TriageError::InvalidJson(_))
    ));

    // Missing required title on HackerOne
    let missing_title = r#"{"severity_rating": "high", "vulnerability_information": "desc"}"#;
    assert!(matches!(
        parse_hackerone_json(missing_title),
        Err(TriageError::MissingRequiredField {
            intake_source: IntakeSource::HackerOne,
            field: "title"
        })
    ));

    // Missing required priority on Bugcrowd
    let missing_prio = r#"{"title": "Bug without priority", "description": "details"}"#;
    assert!(matches!(
        parse_bugcrowd_json(missing_prio),
        Err(TriageError::MissingRequiredField {
            intake_source: IntakeSource::Bugcrowd,
            field: "priority"
        })
    ));

    // Invalid SARIF version
    let bad_sarif = r#"{"version": "1.0.0", "runs": []}"#;
    assert!(matches!(
        parse_sarif_json(bad_sarif),
        Err(TriageError::InvalidJson(_))
    ));

    // Too many items
    let many_items = format!(
        "[{}]",
        std::iter::repeat_n(
            r#"{"title":"x","severity_rating":"low"}"#,
            MAX_INTAKE_ITEMS + 1
        )
        .collect::<Vec<_>>()
        .join(",")
    );
    assert!(matches!(
        parse_hackerone_json(&many_items),
        Err(TriageError::TooManyItems { .. })
    ));

    // NaN, Infinity, negative, and >1.0 EPSS rejected
    assert!(matches!(
        EpssScore::new(f64::NAN),
        Err(TriageError::InvalidEpssScore(_))
    ));
    assert!(matches!(
        EpssScore::new(f64::INFINITY),
        Err(TriageError::InvalidEpssScore(_))
    ));
    assert!(matches!(
        EpssScore::new(f64::NEG_INFINITY),
        Err(TriageError::InvalidEpssScore(_))
    ));
    assert!(matches!(
        EpssScore::new(-0.01),
        Err(TriageError::InvalidEpssScore(_))
    ));
    assert!(matches!(
        EpssScore::new(1.05),
        Err(TriageError::InvalidEpssScore(_))
    ));
    assert!(matches!(
        compute_triage_priority(
            TriageSeverity::High,
            false,
            Some(f64::NAN),
            ExposureFactor::Authenticated
        ),
        Err(TriageError::InvalidEpssScore(_))
    ));

    let bad_epss_json = r#"{
        "title": "Bad EPSS",
        "severity_rating": "high",
        "epss_score": 1.42
    }"#;
    assert!(matches!(
        parse_hackerone_json(bad_epss_json),
        Err(TriageError::InvalidEpssScore(_))
    ));
}

#[test]
fn kev_and_epss_priority_sorting_is_deterministic() -> Result<(), Box<dyn std::error::Error>> {
    let base_ts = 1_770_000_000i64;
    let make_finding =
        |id: &str, severity: TriageSeverity, in_kev: bool, epss: Option<f64>| TriageFinding {
            id: id.to_string(),
            source: IntakeSource::HackerOne,
            title: format!("Finding {id}"),
            description: String::new(),
            severity,
            cwe_ids: Vec::new(),
            cve_ids: Vec::new(),
            reporter: None,
            program: None,
            target_url: None,
            reference_urls: Vec::new(),
            submitted_at_epoch_secs: Some(base_ts),
            updated_at_epoch_secs: Some(base_ts),
            in_kev,
            epss_score: epss,
            exposure: ExposureFactor::ExternalInternet,
            sanitization_warnings: Vec::new(),
        };

    // High + KEV (low EPSS) MUST outrank High + non-KEV (EPSS=0.99).
    // Between two equal-severity non-KEV items, higher EPSS strictly wins (even for close EPSS values).
    let findings = vec![
        make_finding(
            "high-nonkev-mid-epss",
            TriageSeverity::High,
            false,
            Some(0.50),
        ),
        make_finding(
            "high-nonkev-max-epss",
            TriageSeverity::High,
            false,
            Some(0.99),
        ),
        make_finding("high-kev-low-epss", TriageSeverity::High, true, Some(0.10)),
        make_finding(
            "high-nonkev-near-tie-b",
            TriageSeverity::High,
            false,
            Some(0.501),
        ),
        make_finding("low-nonkev", TriageSeverity::Low, false, Some(0.05)),
    ];

    let policy = SlaPolicy::default();
    let queue_a = build_triage_queue(findings.clone(), base_ts + 86_400, &policy)?;
    let mut reversed = findings;
    reversed.reverse();
    let queue_b = build_triage_queue(reversed, base_ts + 86_400, &policy)?;

    let ids_a: Vec<&str> = queue_a.iter().map(|e| e.finding.id.as_str()).collect();
    let ids_b: Vec<&str> = queue_b.iter().map(|e| e.finding.id.as_str()).collect();
    assert_eq!(ids_a, ids_b);
    assert_eq!(
        ids_a,
        vec![
            "high-kev-low-epss",
            "high-nonkev-max-epss",
            "high-nonkev-near-tie-b",
            "high-nonkev-mid-epss",
            "low-nonkev",
        ]
    );
    assert_eq!(queue_a[0].priority.tier, PriorityTier::P0Critical);
    assert!(queue_a[0].priority.score > queue_a[1].priority.score);
    Ok(())
}

#[test]
fn evaluates_sla_on_track_due_soon_breached_and_stale_states() {
    let policy = SlaPolicy::default();
    let now = 1_770_000_000i64;
    let day = 86_400i64;

    let make = |sev: TriageSeverity, in_kev: bool, age_d: i64, upd_d: i64| TriageFinding {
        id: "f".to_string(),
        source: IntakeSource::Bugcrowd,
        title: "Test".to_string(),
        description: String::new(),
        severity: sev,
        cwe_ids: Vec::new(),
        cve_ids: Vec::new(),
        reporter: None,
        program: None,
        target_url: None,
        reference_urls: Vec::new(),
        submitted_at_epoch_secs: Some(now - age_d * day),
        updated_at_epoch_secs: Some(now - upd_d * day),
        in_kev,
        epss_score: None,
        exposure: ExposureFactor::Authenticated,
        sanitization_warnings: Vec::new(),
    };

    // OnTrack: Critical age 2d, updated 1d ago (SLA 7d, 5d remaining > 3d window)
    let on_track =
        evaluate_sla_staleness(&make(TriageSeverity::Critical, false, 2, 1), now, &policy);
    assert_eq!(on_track.sla_deadline_days, 7);
    assert_eq!(on_track.status, SlaStatus::OnTrack);

    // DueSoon: Critical age 5d, updated 1d ago (2d remaining <= 3d window)
    let due_soon =
        evaluate_sla_staleness(&make(TriageSeverity::Critical, false, 5, 1), now, &policy);
    assert_eq!(due_soon.status, SlaStatus::DueSoon { days_remaining: 2 });

    // Breached: Critical age 10d (3d overdue)
    let breached =
        evaluate_sla_staleness(&make(TriageSeverity::Critical, false, 10, 1), now, &policy);
    assert_eq!(breached.status, SlaStatus::Breached { overdue_days: 3 });

    // KEV tightens Medium (90d) down to 14d -> age 16d is Breached by 2d
    let kev_breached =
        evaluate_sla_staleness(&make(TriageSeverity::Medium, true, 16, 1), now, &policy);
    assert_eq!(kev_breached.sla_deadline_days, 14);
    assert_eq!(kev_breached.status, SlaStatus::Breached { overdue_days: 2 });

    // Stale: High age 16d, last updated 15d ago (within 30d SLA, >= 14d stale threshold)
    let stale = evaluate_sla_staleness(&make(TriageSeverity::High, false, 16, 15), now, &policy);
    assert_eq!(
        stale.status,
        SlaStatus::Stale {
            days_since_update: 15
        }
    );
}

#[test]
fn neutralizes_adversarial_ssrf_xss_and_csv_formula_injection()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Direct SSRF / dangerous scheme URL validation
    for bad_url in [
        "javascript:alert(1)",
        "JAVASCRIPT:alert(document.cookie)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/internal",
        "http://[::1]/admin",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://localhost/health",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5/secret",
        "http://192.168.1.1/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "https://good.example.com@169.254.169.254/latest/meta-data/",
    ] {
        assert!(
            validate_safe_reference_url(bad_url).is_err(),
            "expected SSRF/unsafe URL to be rejected: {bad_url}"
        );
    }

    assert!(validate_safe_reference_url("https://app.example.com/api/v1/items?id=1").is_ok());

    // 2. Malicious bounty report containing XSS, SSRF, and CSV formula payloads
    let adversarial_json = r#"[
        {
            "id": "=CMD|' /C calc'!A0",
            "title": "=CMD|' /C calc'!A0 <script>alert(1)</script>",
            "vulnerability_information": "PoC: <img src=x onerror=alert(1)>",
            "severity_rating": "high",
            "reporter": "+1+1",
            "program": "@SUM(1,1)",
            "target_url": "http://169.254.169.254/latest/meta-data/",
            "references": [
                "javascript:alert(1)",
                "http://127.0.0.1/admin",
                "https://docs.example.com/advisory/1"
            ],
            "submitted_at": 1770000000
        },
        {
            "id": "-2+3",
            "title": "   @HYPERLINK(\"http://evil.example\")",
            "vulnerability_information": "Leading whitespace formula trigger",
            "severity_rating": "medium",
            "reporter": "\t=1+1",
            "program": "\r=2+2",
            "target_url": "javascript:alert(1)",
            "submitted_at": 1770000000
        }
    ]"#;

    let findings = parse_hackerone_json(adversarial_json)?;
    assert_eq!(findings.len(), 2);

    // Unsafe URLs must be stripped at intake; only valid public HTTPS survives
    assert_eq!(findings[0].target_url, None);
    assert_eq!(
        findings[0].reference_urls,
        vec!["https://docs.example.com/advisory/1"]
    );
    assert!(!findings[0].sanitization_warnings.is_empty());
    assert_eq!(findings[1].target_url, None);

    let queue = build_triage_queue(findings, 1_770_086_400, &SlaPolicy::default())?;

    // CSV export: ZERO raw SSRF URLs and ZERO unprefixed formula triggers
    let csv = export_triage_queue_csv(&queue);
    assert!(!csv.contains("169.254.169.254"));
    assert!(!csv.contains("javascript:alert"));
    assert!(csv.contains("\"'=CMD|' /C calc'!A0\""));
    assert!(csv.contains("\"'+1+1\""));
    assert!(csv.contains("\"'@SUM(1,1)\""));
    assert!(csv.contains("\"'-2+3\""));
    assert!(csv.contains("\"'=1+1\""));
    assert!(csv.contains("\"'=2+2\""));
    assert_eq!(sanitize_csv_cell("=SUM(A1:A2)"), "\"'=SUM(A1:A2)\"");
    assert_eq!(sanitize_csv_cell("+1+1"), "\"'+1+1\"");
    assert_eq!(sanitize_csv_cell("-1+1"), "\"'-1+1\"");
    assert_eq!(sanitize_csv_cell("@SUM(1,1)"), "\"'@SUM(1,1)\"");
    assert_eq!(sanitize_csv_cell("\t=1+1"), "\"'\t=1+1\"");
    assert_eq!(sanitize_csv_cell("\r=2+2"), "\"'\r=2+2\"");

    // Markdown & HTML exports: ZERO raw <script> or javascript: or metadata IPs
    let md = export_triage_queue_markdown(&queue);
    assert!(!md.contains("<script>"));
    assert!(!md.contains("javascript:"));
    assert!(!md.contains("169.254.169.254"));
    assert!(md.contains("&lt;script&gt;alert\\(1\\)&lt;/script&gt;"));

    let html = export_triage_queue_html(&queue);
    assert!(!html.contains("<script>"));
    assert!(!html.contains("javascript:"));
    assert!(!html.contains("169.254.169.254"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert_eq!(
        escape_html("<script>alert(\"x\")</script>"),
        "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
    );

    Ok(())
}

#[test]
fn rejects_overflowing_and_malformed_iso8601_timestamps_without_panic() {
    for bad_ts in [
        "999999999999-01-01",
        "99999999999999999-01-01",
        "0000-01-01",
        "+2026-01-01",
        "2026-+1-01",
        "2026-01-01T+1:00:00Z",
        "2026-01-01T12:00:00.abcZ",
    ] {
        let payload = serde_json::json!({
            "id": "H1-TS-OVERFLOW",
            "title": "Timestamp boundary test",
            "severity_rating": "high",
            "submitted_at": bad_ts
        })
        .to_string();
        assert!(
            matches!(
                parse_hackerone_json(&payload),
                Err(TriageError::InvalidTimestamp(_))
            ),
            "expected InvalidTimestamp for '{bad_ts}'"
        );
    }
}

#[test]
fn escapes_markdown_links_images_and_backslash_pipe_breakout()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(sanitize_markdown_cell(r"a\|b"), r"a\\\|b");
    assert_eq!(
        sanitize_markdown_cell("[Click PoC](javascript:alert(1))"),
        r"\[Click PoC\]\(javascript:alert\(1\)\)"
    );
    assert_eq!(
        sanitize_markdown_cell("![img](http://169.254.169.254/latest/meta-data/)"),
        r"!\[img\]\(http://169.254.169.254/latest/meta-data/\)"
    );

    let payload = serde_json::json!([
        {
            "id": r"a\|b",
            "title": "[Click PoC](javascript:alert(1))",
            "severity_rating": "high",
            "submitted_at": 1_770_000_000i64
        },
        {
            "id": "H1-MD-IMG",
            "title": "![img](http://169.254.169.254/latest/meta-data/)",
            "severity_rating": "medium",
            "submitted_at": 1_770_000_000i64
        }
    ])
    .to_string();

    let findings = parse_hackerone_json(&payload)?;
    let queue = build_triage_queue(findings, 1_770_086_400, &SlaPolicy::default())?;
    let md = export_triage_queue_markdown(&queue);

    assert!(md.contains(r"a\\\|b"));
    assert!(md.contains(r"\[Click PoC\]\(javascript:alert\(1\)\)"));
    assert!(md.contains(r"!\[img\]\(http://169.254.169.254/latest/meta-data/\)"));
    assert!(!md.contains("[Click PoC](javascript:"));
    assert!(!md.contains("![img](http://"));
    Ok(())
}

#[test]
fn enforces_epss_score_serde_bounds_and_strict_url_port_digits()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(serde_json::from_str::<EpssScore>("99.0").is_err());
    assert!(serde_json::from_str::<EpssScore>("-0.1").is_err());
    assert!(EpssScore::try_from(99.0).is_err());
    assert!(EpssScore::try_from(f64::NAN).is_err());
    assert!(EpssScore::try_from(f64::INFINITY).is_err());

    let valid: EpssScore = serde_json::from_str("0.75")?;
    assert_eq!(valid.value(), 0.75);
    assert_eq!(serde_json::to_string(&valid)?, "0.75");

    assert!(validate_safe_reference_url("https://app.example.com:+80/path").is_err());
    assert!(validate_safe_reference_url("https://app.example.com:443/path").is_ok());
    Ok(())
}

//! A code review as it leaves Penta: the words of a finding can quote a credential.

use std::collections::HashMap;

use domain::review::{ReviewFinding, ScanReport, Triage, export_sarif};

use crate::SecretScanner;

/// The findings with every secret in their words masked; none when they cannot be masked.
#[must_use]
pub fn safe_review_findings(findings: &[ReviewFinding]) -> Vec<ReviewFinding> {
    SecretScanner::new()
        .redact_safe_strings(&findings.to_vec())
        .map_or_else(|_| Vec::new(), |(safe, _)| safe)
}

/// The SARIF report as it is written. The words are masked before the report escapes them;
/// findings that cannot be masked are not written.
#[must_use]
pub fn safe_review_sarif(
    findings: &[ReviewFinding],
    triage: &HashMap<String, Triage>,
    scan: Option<&ScanReport>,
) -> String {
    let scanner = SecretScanner::new();
    let triage = scanner
        .redact_safe_strings(triage)
        .map_or_else(|_| HashMap::new(), |(safe, _)| safe);
    scanner
        .redact_safe(&export_sarif(
            &safe_review_findings(findings),
            &triage,
            scan,
        ))
        .0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn report_of(message: &str) -> String {
        let text = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "t", "rules": []}},
                "results": [{
                    "ruleId": "r",
                    "level": "warning",
                    "message": {"text": message},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "a.js"},
                        "region": {"startLine": 1},
                    }}],
                }],
            }],
        });
        let read = domain::review::parse_sarif(&text.to_string(), None).unwrap();
        safe_review_sarif(&read.findings, &HashMap::new(), None)
    }

    #[test]
    fn the_sarif_report_masks_a_credential_header_quoted_by_a_finding() {
        let report = report_of("sent Authorization: Bearer opaquecredentialvalue");
        assert!(
            report.contains("sent Authorization: Bearer [REDACTED]"),
            "{report}"
        );
        assert!(!report.contains("opaquecredential"), "{report}");
    }

    #[test]
    fn the_sarif_report_masks_a_quoted_member_the_file_would_escape() {
        // Put together here, so that no scanner takes this file for a leak.
        let made_up = ["Zq7Lm2", "Xa4Kp9"].concat();
        let report = report_of(&format!(r#"body {{"password": "{made_up}"}} returned"#));
        serde_json::from_str::<serde_json::Value>(&report).unwrap();
        assert!(!report.contains(&made_up), "{report}");
    }
}

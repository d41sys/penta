//! The attestation report: which systems were tested and when, how, and for each finding its
//! proof of concept and whether a fix was verified. Built from workspace records only.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::EnrichedFinding;
use super::markdown;
use super::pdf::{capitalised, utc_minute};
use crate::store::{
    CoverageEntryRecord, FindingLane, TestedSystem, finding_is_open, finding_is_resolved,
    given_by_words,
};

/// What the attestation report is built from. `findings` must already be redacted.
#[derive(Debug, Clone, Copy)]
pub struct AttestationInput<'a> {
    pub workspace_name: &'a str,
    /// The hosts the workspace scope allows.
    pub scope: &'a [String],
    pub systems: &'a [TestedSystem],
    pub coverage: &'a [CoverageEntryRecord],
    pub findings: &'a [EnrichedFinding],
    pub generated_at_ms: i64,
}

/// A Markdown cell: pipes escaped, line breaks folded.
fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// The attestation report as Markdown.
#[must_use]
pub fn export_attestation_markdown(input: &AttestationInput<'_>) -> String {
    let mut out = String::from("# Penta attestation report\n\n");
    let _ = writeln!(
        out,
        "Workspace **{}**. Generated {}.\n",
        cell(input.workspace_name),
        utc_minute(input.generated_at_ms)
    );

    // Testing window: the earliest and latest recorded activity of any kind.
    let times = input
        .systems
        .iter()
        .flat_map(|s| [s.first_ms, s.last_ms])
        .chain(input.coverage.iter().map(|c| c.updated_at_ms))
        .chain(input.findings.iter().map(|f| f.finding.created_at_ms))
        .chain(
            input
                .findings
                .iter()
                .flat_map(|f| f.retests.iter().map(|r| r.timestamp_ms)),
        )
        .filter(|&t| t > 0);
    let window = times.fold(None, |acc: Option<(i64, i64)>, t| {
        Some(acc.map_or((t, t), |(lo, hi)| (lo.min(t), hi.max(t))))
    });
    out.push_str("## Testing window\n\n");
    match window {
        Some((from, to)) => {
            let _ = writeln!(out, "From {} to {}.\n", utc_minute(from), utc_minute(to));
        }
        None => out.push_str("No testing activity is recorded in this workspace.\n\n"),
    }

    out.push_str("## Systems tested\n\n");
    if input.scope.is_empty() {
        out.push_str("The workspace scope lists no hosts.\n\n");
    } else {
        let _ = writeln!(
            out,
            "In scope: {}.\n",
            input
                .scope
                .iter()
                .map(|h| format!("`{}`", cell(h)))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if input.systems.is_empty() {
        out.push_str("No traffic was recorded.\n\n");
    } else {
        out.push_str("| Host | Exchanges | First seen | Last seen |\n|---|---:|---|---|\n");
        for s in input.systems {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                cell(&s.host),
                s.exchanges,
                utc_minute(s.first_ms),
                utc_minute(s.last_ms)
            );
        }
        out.push('\n');
    }

    out.push_str("## Methodology\n\n");
    let exchanges: u64 = input.systems.iter().map(|s| s.exchanges).sum();
    let retests: usize = input.findings.iter().map(|f| f.retests.len()).sum();
    let _ = writeln!(
        out,
        "- Traffic: {exchanges} exchange{} to {} host{} recorded through Penta.",
        if exchanges == 1 { "" } else { "s" },
        input.systems.len(),
        if input.systems.len() == 1 { "" } else { "s" }
    );
    let mut areas: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
    for c in input.coverage {
        *areas
            .entry(c.risk_area.as_str())
            .or_default()
            .entry(c.outcome.as_str())
            .or_default() += 1;
    }
    if areas.is_empty() {
        out.push_str("- Coverage ledger: nothing recorded.\n");
    } else {
        let _ = writeln!(
            out,
            "- Coverage ledger: {} entr{} across {} risk area{}:",
            input.coverage.len(),
            if input.coverage.len() == 1 {
                "y"
            } else {
                "ies"
            },
            areas.len(),
            if areas.len() == 1 { "" } else { "s" }
        );
        for (area, outcomes) in &areas {
            let parts: Vec<String> = outcomes
                .iter()
                .map(|(o, n)| format!("{n} {}", o.replace('_', " ")))
                .collect();
            let _ = writeln!(out, "  - {}: {}", cell(area), parts.join(", "));
        }
    }
    let lane_count = |lane: FindingLane| {
        input
            .findings
            .iter()
            .filter(|f| f.verdict.lane == lane)
            .count()
    };
    let _ = writeln!(
        out,
        "- Findings: {} recorded; {} exploited, {} candidate, {} not exploitable.",
        input.findings.len(),
        lane_count(FindingLane::Exploited),
        lane_count(FindingLane::Candidate),
        lane_count(FindingLane::Refuted)
    );
    let _ = writeln!(
        out,
        "- Fix verification: {retests} retest{} replaying a finding's PoC or recorded exchange under the workspace scope policy.\n",
        if retests == 1 { "" } else { "s" }
    );

    out.push_str("## Findings\n\n");
    if input.findings.is_empty() {
        out.push_str("No findings are recorded.\n");
        return out;
    }
    out.push_str(
        "| ID | Title | Severity | State | Proof of concept | Fix verification | Outcome | Verdict |\n\
         |---|---|---|---|---|---|---|---|\n",
    );
    for item in input.findings {
        let f = &item.finding;
        let poc = match (
            f.poc_script
                .as_deref()
                .is_some_and(|p| !p.trim().is_empty()),
            item.evidence.len() + usize::from(f.traffic_id.is_some()),
        ) {
            (true, 0) => "PoC recorded".to_string(),
            (true, n) => format!("PoC and {n} exchange{}", if n == 1 { "" } else { "s" }),
            (false, 0) => "None recorded".to_string(),
            (false, n) => format!("{n} exchange{}", if n == 1 { "" } else { "s" }),
        };
        let fix = item
            .retests
            .iter()
            .max_by_key(|r| (r.timestamp_ms, r.id))
            .map_or_else(
                || "Not retested".to_string(),
                |r| {
                    let by = given_by_words(&r.given_by)
                        .map_or_else(String::new, |by| format!(", {by}"));
                    format!(
                        "{} on {}{by}{}",
                        capitalised(&r.verdict),
                        utc_minute(r.timestamp_ms),
                        item.kept_words(r)
                    )
                },
            );
        let triage = item
            .triage
            .as_ref()
            .map_or("", |t| t.triage_status.as_str());
        let state = if finding_is_open(&f.status, triage, item.verdict.lane) {
            "Open"
        } else if finding_is_resolved(&f.status, triage) {
            "Closed"
        } else {
            FindingLane::Refuted.label()
        };
        let mut verdict = item.verdict_words();
        if item.verdict.new_result_disagrees {
            let _ = write!(verdict, ". {}", super::DISAGREES);
        }
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} | {} | {verdict} |",
            cell(&f.id),
            // A pipe ends a cell, also one inside a code span.
            markdown::line(&f.title)
                .replace("\\|", "|")
                .replace('|', "\\|"),
            capitalised(&f.severity),
            item.verdict.lane.label(),
            poc,
            fix,
            state
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{FindingRecord, FindingRetestRecord};

    #[test]
    fn attestation_lists_systems_window_methodology_and_fix_status() {
        let mut finding = EnrichedFinding {
            verdict: Default::default(),
            screenshots: Vec::new(),
            finding: FindingRecord {
                id: "F-1".to_string(),
                title: "IDOR | invoices".to_string(),
                severity: "high".to_string(),
                vuln_class: "CWE-639".to_string(),
                status: "fixed".to_string(),
                asset_id: None,
                traffic_id: Some(4),
                summary: String::new(),
                poc_script: Some("curl -i https://shop.test/api/invoices/2".to_string()),
                created_at_ms: 1_700_000_000_000,
            },
            triage: None,
            evidence: Vec::new(),
            cvss4: None,
            retests: vec![FindingRetestRecord {
                id: 9,
                finding_id: "F-1".to_string(),
                timestamp_ms: 1_700_000_900_000,
                verdict: "fixed".to_string(),
                status_code: Some(403),
                summary: "now 403".to_string(),
                evidence_blob_hash: None,
                given_by: String::new(),
            }],
        };
        let systems = [TestedSystem {
            host: "shop.test".to_string(),
            exchanges: 12,
            first_ms: 1_699_999_000_000,
            last_ms: 1_700_000_500_000,
        }];
        finding.verdict.lane = FindingLane::Exploited;
        let md = export_attestation_markdown(&AttestationInput {
            workspace_name: "shop",
            scope: &["shop.test".to_string()],
            systems: &systems,
            coverage: &[],
            findings: std::slice::from_ref(&finding),
            generated_at_ms: 1_700_001_000_000,
        });
        assert!(md.contains("| `shop.test` | 12 |"));
        assert!(md.contains(&format!(
            "From {} to {}.",
            utc_minute(1_699_999_000_000),
            utc_minute(1_700_000_900_000)
        )));
        assert!(md.contains("1 exploited, 0 candidate, 0 not exploitable"));
        assert!(md.contains("IDOR \\| invoices"));
        assert!(md.contains("PoC and 1 exchange"));
        assert!(md.contains(&format!("Fixed on {}", utc_minute(1_700_000_900_000))));
        assert!(md.contains("| Closed |"));

        // A refuted candidate is not open, though nothing resolved it.
        let mut refuted = finding.clone();
        refuted.finding.status = "candidate".to_string();
        refuted.retests.clear();
        refuted.verdict.lane = FindingLane::Refuted;
        let md = export_attestation_markdown(&AttestationInput {
            workspace_name: "shop",
            scope: &[],
            systems: &systems,
            coverage: &[],
            findings: &[refuted],
            generated_at_ms: 1_700_001_000_000,
        });
        assert!(md.contains("| Not exploitable |") && !md.contains("| Open |"));
    }

    #[test]
    fn attestation_of_an_empty_workspace_says_nothing_is_recorded() {
        let md = export_attestation_markdown(&AttestationInput {
            workspace_name: "empty",
            scope: &[],
            systems: &[],
            coverage: &[],
            findings: &[],
            generated_at_ms: 0,
        });
        assert!(md.contains("No testing activity is recorded"));
        assert!(md.contains("No traffic was recorded."));
        assert!(md.contains("No findings are recorded."));
    }
}

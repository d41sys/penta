//! Multi-format Finding exporters (`CSV`, `JSON`, `Markdown`, `SARIF 2.1.0`)
//! including PoE levels, triage status, fingerprints, and bound traffic evidence.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::store::{FindingEvidenceRecord, FindingRecord, FindingTriageRecord};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedFinding {
    pub finding: FindingRecord,
    pub triage: Option<FindingTriageRecord>,
    pub evidence: Vec<FindingEvidenceRecord>,
}

/// Merge raw findings with their triage metadata and bound traffic evidence links.
#[must_use]
pub fn enrich_findings(
    findings: &[FindingRecord],
    triages: &[FindingTriageRecord],
    evidence: &[FindingEvidenceRecord],
) -> Vec<EnrichedFinding> {
    let triage_map: HashMap<&str, &FindingTriageRecord> =
        triages.iter().map(|t| (t.finding_id.as_str(), t)).collect();
    let mut ev_map: HashMap<&str, Vec<FindingEvidenceRecord>> = HashMap::new();
    for ev in evidence {
        ev_map
            .entry(ev.finding_id.as_str())
            .or_default()
            .push(ev.clone());
    }
    findings
        .iter()
        .map(|f| EnrichedFinding {
            finding: f.clone(),
            triage: triage_map.get(f.id.as_str()).copied().cloned(),
            evidence: ev_map.remove(f.id.as_str()).unwrap_or_default(),
        })
        .collect()
}

/// Export enriched findings as RFC 4180 CSV.
#[must_use]
pub fn export_findings_csv(items: &[EnrichedFinding]) -> String {
    let mut out = String::from(
        "id,title,severity,vuln_class,status,triage_status,poe_level,asset_id,traffic_id,evidence_count,fingerprint,summary\n",
    );
    for item in items {
        let f = &item.finding;
        let triage_status = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let fp = item.triage.as_ref().map_or("", |t| t.fingerprint.as_str());
        let row = [
            csv_escape(&f.id),
            csv_escape(&f.title),
            csv_escape(&f.severity),
            csv_escape(&f.vuln_class),
            csv_escape(&f.status),
            csv_escape(triage_status),
            csv_escape(poe),
            csv_escape(f.asset_id.as_deref().unwrap_or("")),
            f.traffic_id.map_or_else(String::new, |id| id.to_string()),
            item.evidence.len().to_string(),
            csv_escape(fp),
            csv_escape(&f.summary),
        ]
        .join(",");
        out.push_str(&row);
        out.push('\n');
    }
    out
}

/// Export enriched findings as structured pretty JSON.
#[must_use]
pub fn export_findings_json(items: &[EnrichedFinding]) -> String {
    serde_json::to_string_pretty(&json!({
        "schema": "penta.findings.v1",
        "count": items.len(),
        "findings": items,
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

/// Export enriched findings as a clean Markdown report.
#[must_use]
pub fn export_findings_markdown(items: &[EnrichedFinding]) -> String {
    let mut out = String::from("# Penta Security Findings Report\n\n");
    out.push_str(&format!("Total findings: **{}**\n\n", items.len()));
    for item in items {
        let f = &item.finding;
        let triage = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        out.push_str(&format!(
            "## [{}] {} (`{}`)\n\n",
            f.severity.to_ascii_uppercase(),
            f.title,
            f.vuln_class
        ));
        out.push_str(&format!(
            "- **Status:** {} | **Triage:** {} | **PoE Level:** {}\n",
            f.status, triage, poe
        ));
        if let Some(asset) = &f.asset_id {
            out.push_str(&format!("- **Asset:** `{asset}`\n"));
        }
        if !item.evidence.is_empty() {
            let ids: Vec<String> = item
                .evidence
                .iter()
                .map(|e| format!("#{} ({})", e.traffic_id, e.poe_level))
                .collect();
            out.push_str(&format!(
                "- **Bound Traffic Evidence:** {}\n",
                ids.join(", ")
            ));
        }
        out.push_str(&format!("\n{}\n\n", f.summary));
    }
    out
}

/// Export enriched findings as SARIF 2.1.0 JSON.
#[must_use]
pub fn export_findings_sarif(items: &[EnrichedFinding]) -> String {
    let results: Vec<Value> = items
        .iter()
        .map(|item| {
            let f = &item.finding;
            let level = match f.severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => "error",
                "medium" => "warning",
                _ => "note",
            };
            let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
            let triage = item
                .triage
                .as_ref()
                .map_or("pending", |t| t.triage_status.as_str());
            json!({
                "ruleId": f.vuln_class,
                "level": level,
                "message": { "text": format!("{}: {}", f.title, f.summary) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.asset_id.as_deref().unwrap_or("workspace")
                        }
                    }
                }],
                "properties": {
                    "finding_id": f.id,
                    "status": f.status,
                    "triage_status": triage,
                    "poe_level": poe,
                    "evidence_count": item.evidence.len()
                }
            })
        })
        .collect();

    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Penta",
                    "informationUri": "https://github.com/d41sys/penta"
                }
            },
            "results": results
        }]
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

fn csv_escape(raw: &str) -> String {
    if raw.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_csv_json_markdown_and_sarif() {
        let finding = FindingRecord {
            id: "f-1".to_string(),
            title: "IDOR on Invoice API".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: Some("origin:127.0.0.1:3000".to_string()),
            traffic_id: Some(7),
            summary: "User B can read User A invoice.".to_string(),
            poc_script: None,
            created_at_ms: 1000,
        };
        let enriched = vec![EnrichedFinding {
            finding,
            triage: Some(FindingTriageRecord {
                finding_id: "f-1".to_string(),
                fingerprint: "fp-abc".to_string(),
                poe_level: "L3".to_string(),
                triage_status: "confirmed".to_string(),
                verification_note: "Confirmed with role diff".to_string(),
                updated_at_ms: 1001,
            }),
            evidence: vec![FindingEvidenceRecord {
                id: 1,
                finding_id: "f-1".to_string(),
                traffic_id: 7,
                poe_level: "L3".to_string(),
                note: "Cross-tenant 200 OK".to_string(),
                created_at_ms: 1001,
            }],
        }];
        let csv = export_findings_csv(&enriched);
        assert!(csv.contains("f-1,IDOR on Invoice API,high,CWE-639,verified,confirmed,L3"));
        let json_str = export_findings_json(&enriched);
        assert!(json_str.contains("penta.findings.v1"));
        let md = export_findings_markdown(&enriched);
        assert!(md.contains("Bound Traffic Evidence"));
        let sarif = export_findings_sarif(&enriched);
        assert!(sarif.contains("\"version\": \"2.1.0\""));
    }
}

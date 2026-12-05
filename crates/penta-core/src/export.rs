//! Multi-format Finding exporters (`CSV`, `JSON`, `Markdown`, `SARIF 2.1.0`)
//! including PoE levels, triage status, fingerprints, and bound traffic evidence.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::store::{
    CoverageEntryRecord, FindingEvidenceRecord, FindingRecord, FindingTriageRecord,
    PassiveAlertRecord,
};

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

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Generate a standalone, zero-external-asset, print-ready HTML/PDF Executive Security Report
/// with an inline SVG severity distribution chart, PoE quality badges, coverage summary,
/// passive alert count, and bound HTTP evidence.
#[must_use]
pub fn export_executive_report_html(
    workspace_name: &str,
    items: &[EnrichedFinding],
    coverage: &[CoverageEntryRecord],
    passive_alerts: &[PassiveAlertRecord],
) -> String {
    let active_findings: Vec<&EnrichedFinding> = items
        .iter()
        .filter(|i| {
            !matches!(
                i.triage.as_ref().map(|t| t.triage_status.as_str()),
                Some("false_positive" | "duplicate" | "ignored")
            )
        })
        .collect();

    let count_sev = |sev: &str| {
        active_findings
            .iter()
            .filter(|i| i.finding.severity.eq_ignore_ascii_case(sev))
            .count()
    };
    let c_crit = count_sev("critical");
    let c_high = count_sev("high");
    let c_med = count_sev("medium");
    let c_low = count_sev("low");
    let max_bar = c_crit.max(c_high).max(c_med).max(c_low).max(1);
    let bar_w = |c: usize| -> usize { (c * 220) / max_bar };

    let mut finding_rows = String::new();
    for item in &active_findings {
        let f = &item.finding;
        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let triage = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let ev_ids: Vec<String> = item
            .evidence
            .iter()
            .map(|e| format!("#{} ({})", e.traffic_id, html_escape(&e.poe_level)))
            .collect();
        finding_rows.push_str(&format!(
            "<article class=\"card\">
              <div class=\"meta\">
                <span class=\"badge sev-{sev_lc}\">{sev}</span>
                <span class=\"badge\">{vuln}</span>
                <span class=\"badge\">PoE {poe}</span>
                <span class=\"badge\">{triage}</span>
              </div>
              <h3>{title}</h3>
              <p>{summary}</p>
              <div class=\"sub\">Asset: <code>{asset}</code> &bull; Bound traffic: {ev}</div>
            </article>",
            sev_lc = html_escape(&f.severity.to_ascii_lowercase()),
            sev = html_escape(&f.severity.to_ascii_uppercase()),
            vuln = html_escape(&f.vuln_class),
            poe = html_escape(poe),
            triage = html_escape(triage),
            title = html_escape(&f.title),
            summary = html_escape(&f.summary),
            asset = html_escape(f.asset_id.as_deref().unwrap_or("workspace")),
            ev = if ev_ids.is_empty() {
                "None".to_string()
            } else {
                ev_ids.join(", ")
            },
        ));
    }

    format!(
        "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\" />
<title>Penta Security Report — {ws}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #16181d; background: #fff; margin: 32px auto; max-width: 900px; line-height: 1.55; }}
  h1, h2, h3 {{ margin: 0 0 8px; letter-spacing: -0.02em; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }}
  .kpi {{ border: 1px solid #d9dde5; border-radius: 8px; padding: 12px 14px; }}
  .kpi-label {{ font-size: 12px; color: #5b6270; }}
  .kpi-val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .card {{ border: 1px solid #d9dde5; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; break-inside: avoid; }}
  .meta {{ display: flex; gap: 8px; margin-bottom: 8px; flex-wrap: wrap; }}
  .badge {{ font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 99px; border: 1px solid #d9dde5; background: #f5f7fa; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; border-color: #fca5a5; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; border-color: #fdba74; }}
  .sev-medium {{ background: #fef3c7; color: #92400e; border-color: #fcd34d; }}
  .sev-low {{ background: #e0f2fe; color: #075985; border-color: #7dd3fc; }}
  .sub {{ font-size: 12px; color: #5b6270; }}
  code {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; }}
  @media print {{ body {{ margin: 0; max-width: none; }} }}
</style>
</head>
<body>
  <h1>Penta Executive Security Assessment Report</h1>
  <div class=\"sub\">Workspace: <strong>{ws}</strong> &bull; Active Findings: {active} (Excluded false positives/duplicates: {excluded})</div>
  <div class=\"kpi-grid\">
    <div class=\"kpi\"><div class=\"kpi-label\">Active Findings</div><div class=\"kpi-val\">{active}</div></div>
    <div class=\"kpi\"><div class=\"kpi-label\">Critical / High</div><div class=\"kpi-val\">{ch}</div></div>
    <div class=\"kpi\"><div class=\"kpi-label\">Coverage Surfaces</div><div class=\"kpi-val\">{cov}</div></div>
    <div class=\"kpi\"><div class=\"kpi-label\">Passive Alerts</div><div class=\"kpi-val\">{pas}</div></div>
  </div>
  <h2>Severity Distribution</h2>
  <svg width=\"360\" height=\"112\" viewBox=\"0 0 360 112\" role=\"img\" aria-label=\"Severity bar chart\">
    <text x=\"0\" y=\"18\" font-size=\"12\" fill=\"#374151\">Critical ({c_crit})</text><rect x=\"95\" y=\"6\" width=\"{bw_c}\" height=\"14\" rx=\"3\" fill=\"#dc2626\" />
    <text x=\"0\" y=\"44\" font-size=\"12\" fill=\"#374151\">High ({c_high})</text><rect x=\"95\" y=\"32\" width=\"{bw_h}\" height=\"14\" rx=\"3\" fill=\"#ea580c\" />
    <text x=\"0\" y=\"70\" font-size=\"12\" fill=\"#374151\">Medium ({c_med})</text><rect x=\"95\" y=\"58\" width=\"{bw_m}\" height=\"14\" rx=\"3\" fill=\"#d97706\" />
    <text x=\"0\" y=\"96\" font-size=\"12\" fill=\"#374151\">Low ({c_low})</text><rect x=\"95\" y=\"84\" width=\"{bw_l}\" height=\"14\" rx=\"3\" fill=\"#0284c7\" />
  </svg>
  <h2>Findings Ledger</h2>
  {rows}
</body>
</html>",
        ws = html_escape(workspace_name),
        active = active_findings.len(),
        excluded = items.len().saturating_sub(active_findings.len()),
        ch = c_crit + c_high,
        cov = coverage.len(),
        pas = passive_alerts.len(),
        bw_c = bar_w(c_crit),
        bw_h = bar_w(c_high),
        bw_m = bar_w(c_med),
        bw_l = bar_w(c_low),
        rows = if finding_rows.is_empty() {
            "<p class=\"sub\">No active findings recorded.</p>".to_string()
        } else {
            finding_rows
        },
    )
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

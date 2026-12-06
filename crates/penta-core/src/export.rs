//! Multi-format Finding exporters (`CSV`, `JSON`, `Markdown`, `SARIF 2.1.0`, `HTML`)
//! with FIRST CVSS v4.0 vector parsing/scoring, PoE levels, triage status,
//! fingerprints, Living Remediation guidance, and bound traffic evidence.

use std::collections::HashMap;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::store::{
    CoverageEntryRecord, FindingEvidenceRecord, FindingRecord, FindingTriageRecord,
    PassiveAlertRecord,
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CvssV4Error {
    #[error("invalid CVSS v4.0 vector: {0}")]
    InvalidVector(String),
}

/// Validated FIRST CVSS v4.0 vector with MacroVector-interpolated score (`0.0–10.0`),
/// qualitative severity rating, and FIRST Section 1.3 nomenclature (`CVSS-B`, `CVSS-BT`,
/// `CVSS-BE`, `CVSS-BTE`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CvssV4Score {
    pub vector: String,
    pub score: f64,
    pub severity: String,
    pub nomenclature: String,
}

/// Strictly parse and validate a FIRST CVSS v4.0 vector string and compute its numeric score (`0.0–10.0`).
///
/// Rejects malformed prefixes, missing mandatory Base metrics (`AV`, `AC`, `AT`, `PR`, `UI`,
/// `VC`, `VI`, `VA`, `SC`, `SI`, `SA`), unknown metrics, or invalid metric values.
pub fn parse_and_score_cvss4(vector_str: &str) -> Result<CvssV4Score, CvssV4Error> {
    let trimmed = vector_str.trim();
    if !trimmed.starts_with("CVSS:4.0/") {
        return Err(CvssV4Error::InvalidVector(
            "vector must start with 'CVSS:4.0/'".to_string(),
        ));
    }
    let parsed = cvss::v4::Vector::from_str(trimmed)
        .map_err(|e| CvssV4Error::InvalidVector(e.to_string()))?;
    let scored = parsed.score();
    let score_val = scored.clone().value();
    let severity = match scored.severity() {
        cvss::Severity::None => "none",
        cvss::Severity::Low => "low",
        cvss::Severity::Medium => "medium",
        cvss::Severity::High => "high",
        cvss::Severity::Critical => "critical",
    };
    Ok(CvssV4Score {
        vector: parsed.to_string(),
        score: score_val,
        severity: severity.to_string(),
        nomenclature: parsed.nomenclature().to_string(),
    })
}

/// Derive a canonical, FIRST-validated CVSS v4.0 base vector and numeric score for a finding
/// when an explicit operator-supplied vector is not already attached.
#[must_use]
pub fn default_cvss4_for_finding(vuln_class: &str, severity: &str) -> CvssV4Score {
    let key = vuln_class.trim().to_ascii_uppercase();
    let vector = match key.as_str() {
        "CWE-89" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CWE-798" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N",
        "CWE-347" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "CWE-918" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:L/SA:N",
        "CWE-639" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
        "CWE-79" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        _ => match severity.trim().to_ascii_lowercase().as_str() {
            "critical" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "high" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            "medium" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
            "low" => "CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            _ => "CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        },
    };
    parse_and_score_cvss4(vector).unwrap_or_else(|_| CvssV4Score {
        vector: vector.to_string(),
        score: 0.0,
        severity: "none".to_string(),
        nomenclature: "CVSS-B".to_string(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedFinding {
    pub finding: FindingRecord,
    pub triage: Option<FindingTriageRecord>,
    pub evidence: Vec<FindingEvidenceRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss4: Option<CvssV4Score>,
}

impl EnrichedFinding {
    /// Validate and attach an explicit FIRST CVSS v4.0 vector and computed score to this finding.
    pub fn with_cvss4_vector(mut self, vector_str: &str) -> Result<Self, CvssV4Error> {
        self.cvss4 = Some(parse_and_score_cvss4(vector_str)?);
        Ok(self)
    }

    /// Return the explicit CVSS v4.0 score if attached, or compute the canonical class/severity default.
    #[must_use]
    pub fn resolved_cvss4(&self) -> CvssV4Score {
        self.cvss4.clone().unwrap_or_else(|| {
            default_cvss4_for_finding(&self.finding.vuln_class, &self.finding.severity)
        })
    }
}

/// Merge raw findings with their triage metadata, bound traffic evidence links, and CVSS v4.0 scores.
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
            cvss4: Some(default_cvss4_for_finding(&f.vuln_class, &f.severity)),
        })
        .collect()
}

/// Export enriched findings as RFC 4180 CSV.
#[must_use]
pub fn export_findings_csv(items: &[EnrichedFinding]) -> String {
    let mut out = String::from(
        "id,title,severity,vuln_class,status,triage_status,poe_level,asset_id,traffic_id,evidence_count,fingerprint,cvss4_score,cvss4_vector,summary\n",
    );
    for item in items {
        let f = &item.finding;
        let triage_status = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let fp = item.triage.as_ref().map_or("", |t| t.fingerprint.as_str());
        let cvss = item.resolved_cvss4();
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
            format!("{:.1}", cvss.score),
            csv_escape(&cvss.vector),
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
    let enriched: Vec<EnrichedFinding> = items
        .iter()
        .map(|item| {
            let mut cloned = item.clone();
            if cloned.cvss4.is_none() {
                cloned.cvss4 = Some(item.resolved_cvss4());
            }
            cloned
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "schema": "penta.findings.v1",
        "count": enriched.len(),
        "findings": enriched,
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
        let cvss = item.resolved_cvss4();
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
        out.push_str(&format!(
            "- **CVSS v4.0:** {:.1} ({} · {}) — `{}`\n",
            cvss.score,
            cvss.nomenclature,
            cvss.severity.to_ascii_uppercase(),
            cvss.vector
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

/// Build a strict GitHub Code Scanning-compatible SARIF 2.1.0 JSON `Value`, populating
/// `tool.driver.rules` (with CWE tags, `security-severity`, and `LivingRemediation` help text),
/// `ruleIndex`, CVSS v4.0 properties, and `partialFingerprints.primaryLocationLineHash`.
#[must_use]
pub fn export_findings_sarif_value(items: &[EnrichedFinding]) -> Value {
    let mut rule_indices: HashMap<String, usize> = HashMap::new();
    let mut rules: Vec<Value> = Vec::new();
    let mut results: Vec<Value> = Vec::with_capacity(items.len());

    for item in items {
        let f = &item.finding;
        let level = sarif_level(&f.severity);
        let cvss = item.resolved_cvss4();
        let rule_id = if f.vuln_class.trim().is_empty() {
            "PENTA-UNCLASSIFIED".to_string()
        } else {
            f.vuln_class.trim().to_string()
        };

        let rule_index = if let Some(&idx) = rule_indices.get(&rule_id) {
            idx
        } else {
            let idx = rules.len();
            rule_indices.insert(rule_id.clone(), idx);
            rules.push(build_sarif_rule(&rule_id, level, &cvss));
            idx
        };

        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let triage = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let artifact_uri = f.asset_id.as_deref().unwrap_or("workspace");
        let primary_hash = compute_primary_location_line_hash(item, &rule_id, artifact_uri);

        let mut partial_fingerprints = json!({
            "primaryLocationLineHash": primary_hash
        });
        if let Some(fp) = item
            .triage
            .as_ref()
            .map(|t| t.fingerprint.trim())
            .filter(|fp| !fp.is_empty())
            && let Some(obj) = partial_fingerprints.as_object_mut()
        {
            obj.insert("pentaFindingFingerprint".to_string(), json!(fp));
        }

        results.push(json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": level,
            "message": { "text": format!("{}: {}", f.title, f.summary) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": artifact_uri
                    },
                    "region": {
                        "startLine": 1
                    }
                }
            }],
            "partialFingerprints": partial_fingerprints,
            "properties": {
                "finding_id": f.id,
                "status": f.status,
                "triage_status": triage,
                "poe_level": poe,
                "evidence_count": item.evidence.len(),
                "security-severity": format!("{:.1}", cvss.score),
                "cvss4_score": cvss.score,
                "cvss4_vector": cvss.vector,
                "cvss4_nomenclature": cvss.nomenclature,
                "poc": f.poc_script
            }
        }));
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Penta",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/d41sys/penta",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

/// Export enriched findings as strict GitHub-compatible SARIF 2.1.0 JSON string.
#[must_use]
pub fn export_findings_sarif(items: &[EnrichedFinding]) -> String {
    serde_json::to_string_pretty(&export_findings_sarif_value(items))
        .unwrap_or_else(|_| "{}".to_string())
}

fn sarif_level(severity: &str) -> &'static str {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

fn cwe_digits(rule_id: &str) -> Option<&str> {
    let rest = rule_id
        .trim()
        .strip_prefix("CWE-")
        .or_else(|| rule_id.trim().strip_prefix("cwe-"))?;
    if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
        Some(rest)
    } else {
        None
    }
}

fn build_sarif_rule(rule_id: &str, default_level: &str, cvss: &CvssV4Score) -> Value {
    let rem = lookup_living_remediation(rule_id);
    let mut tags = vec!["security".to_string()];
    let help_uri = if let Some(num) = cwe_digits(rule_id) {
        tags.push(format!("external/cwe/cwe-{num}"));
        format!("https://cwe.mitre.org/data/definitions/{num}.html")
    } else {
        "https://github.com/d41sys/penta".to_string()
    };
    for std_ref in &rem.standard_refs {
        tags.push(std_ref.clone());
    }

    let safe_name: String = rule_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let help_text = format!(
        "Remediation: {}\nVerification: {}\nStandards: {}",
        rem.remediation,
        rem.verification_step,
        rem.standard_refs.join(", ")
    );
    let help_markdown = format!(
        "### Remediation ({})\n\n{}\n\n### Verification\n\n{}\n\n### References\n\n{}",
        rem.vuln_class,
        rem.remediation,
        rem.verification_step,
        rem.standard_refs
            .iter()
            .map(|r| format!("- {r}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    json!({
        "id": rule_id,
        "name": format!("PentaRule_{safe_name}"),
        "shortDescription": {
            "text": format!("Penta security rule for {}", rem.vuln_class)
        },
        "fullDescription": {
            "text": rem.remediation
        },
        "helpUri": help_uri,
        "help": {
            "text": help_text,
            "markdown": help_markdown
        },
        "defaultConfiguration": {
            "level": default_level
        },
        "properties": {
            "tags": tags,
            "precision": "high",
            "security-severity": format!("{:.1}", cvss.score),
            "cvss4_vector": cvss.vector
        }
    })
}

fn compute_primary_location_line_hash(
    item: &EnrichedFinding,
    rule_id: &str,
    artifact_uri: &str,
) -> String {
    let seed = item
        .triage
        .as_ref()
        .map(|t| t.fingerprint.trim())
        .filter(|fp| !fp.is_empty())
        .map_or_else(
            || {
                format!(
                    "{rule_id}\0{artifact_uri}\0{}",
                    item.finding.title.trim().to_ascii_lowercase()
                )
            },
            |fp| format!("{rule_id}\0{artifact_uri}\0{fp}"),
        );
    let digest = blake3::hash(seed.as_bytes()).to_hex().to_string();
    format!("{}:1", &digest[..32])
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
        let cvss = item.resolved_cvss4();
        let ev_ids: Vec<String> = item
            .evidence
            .iter()
            .map(|e| format!("#{} ({})", e.traffic_id, html_escape(&e.poe_level)))
            .collect();
        finding_rows.push_str(&format!(
            "<article class=\"card\">
              <div class=\"meta\">
                <span class=\"badge sev-{sev_lc}\">{sev}</span>
                <span class=\"badge\">CVSS 4.0 {cvss_score:.1}</span>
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
            cvss_score = cvss.score,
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

/// Standardized entry from Penta's Living Findings & Remediation Library (SysReptor/Ghostwriter pattern).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivingRemediation {
    pub vuln_class: String,
    pub standard_refs: Vec<String>,
    pub remediation: String,
    pub verification_step: String,
}

/// Look up pre-approved, standards-grounded remediation text for a CWE/OWASP class so testers
/// never rewrite boilerplate across reports.
#[must_use]
pub fn lookup_living_remediation(vuln_class: &str) -> LivingRemediation {
    let key = vuln_class.trim().to_ascii_uppercase();
    match key.as_str() {
        "CWE-639" => LivingRemediation {
            vuln_class: "CWE-639".to_string(),
            standard_refs: vec![
                "OWASP API1:2023 (BOLA)".to_string(),
                "OWASP WSTG-ATHZ-04".to_string(),
                "OWASP ASVS v5.0 V4".to_string(),
            ],
            remediation: "Enforce server-side object ownership and tenant checks on every read/write handler; bind resource lookups directly to the authenticated principal.".to_string(),
            verification_step: "Replay the target endpoint using UserA and UserB credentials via Role Diff and confirm HTTP 403/404 for cross-tenant IDs.".to_string(),
        },
        "CWE-89" => LivingRemediation {
            vuln_class: "CWE-89".to_string(),
            standard_refs: vec![
                "OWASP WSTG-INPV-05".to_string(),
                "OWASP ASVS v5.0 V5".to_string(),
                "NIST SP 800-218 (SSDF PW)".to_string(),
            ],
            remediation: "Replace dynamic SQL concatenation with parameterized prepared statements, enforce strict input typing, and apply least-privilege DB roles.".to_string(),
            verification_step: "Re-run the original PoC query and verify no SQL syntax manipulation, boolean differential, or DB error leakage occurs.".to_string(),
        },
        "CWE-79" => LivingRemediation {
            vuln_class: "CWE-79".to_string(),
            standard_refs: vec![
                "OWASP WSTG-CLNT-01".to_string(),
                "OWASP ASVS v5.0 V5/V17".to_string(),
            ],
            remediation: "Apply context-aware output encoding, eliminate raw HTML sinks, and deploy a strict nonce-based Content-Security-Policy.".to_string(),
            verification_step: "Confirm reflected/stored payloads are HTML-escaped in responses and blocked by CSP.".to_string(),
        },
        "CWE-347" => LivingRemediation {
            vuln_class: "CWE-347".to_string(),
            standard_refs: vec![
                "OWASP WSTG-SESS-10".to_string(),
                "OWASP ASVS v5.0 V3".to_string(),
            ],
            remediation: "Pin explicit asymmetric signing algorithms server-side, reject alg=none, validate exp/iss/aud claims, and manage keys via KMS/Vault.".to_string(),
            verification_step: "Replay an unsigned or algorithm-confused JWT and verify strict HTTP 401 rejection.".to_string(),
        },
        "CWE-798" => LivingRemediation {
            vuln_class: "CWE-798".to_string(),
            standard_refs: vec![
                "OWASP Secrets Management Cheat Sheet".to_string(),
                "NIST CSF 2.0 (PR.AA)".to_string(),
                "MITRE ATT&CK T1552".to_string(),
            ],
            remediation: "Revoke and rotate exposed credentials immediately, migrate to encrypted Vault/Dynamic Secrets, broker AI agent calls through Agent Vault Access Bundles, and enable pre-commit/CI secret scanning.".to_string(),
            verification_step: "Confirm revoked key returns 401/403 from upstream provider and `penta protect scan --fail-on-hit` passes cleanly.".to_string(),
        },
        "CWE-918" => LivingRemediation {
            vuln_class: "CWE-918".to_string(),
            standard_refs: vec![
                "OWASP API7:2023 (SSRF)".to_string(),
                "NIST SP 800-207 (ZTA)".to_string(),
            ],
            remediation: "Enforce an explicit outbound destination allowlist, pin and validate resolved IP addresses at dial time (blocking RFC1918/loopback/metadata), and re-validate HTTP redirects.".to_string(),
            verification_step: "Verify attempts to fetch 169.254.169.254, 127.0.0.1, and redirect-chained private IPs are rejected.".to_string(),
        },
        _ => LivingRemediation {
            vuln_class: if key.is_empty() { "UNCLASSIFIED".to_string() } else { key },
            standard_refs: vec!["OWASP ASVS v5.0".to_string(), "NIST CSF 2.0".to_string()],
            remediation: "Apply defense-in-depth least-privilege controls, validate untrusted inputs at trust boundaries, and add an automated regression check in CI.".to_string(),
            verification_step: "Replay the minimal standalone PoC after patching and record a `fixed` retest verdict.".to_string(),
        },
    }
}

/// Cross-tool fingerprint deduplication: collapses duplicate findings sharing the same normalized
/// triage fingerprint (or `vuln_class + asset_id`), keeping the highest severity & PoE level while
/// merging all distinct bound evidence receipts.
#[must_use]
pub fn deduplicate_enriched_findings(items: &[EnrichedFinding]) -> Vec<EnrichedFinding> {
    let mut order: Vec<String> = Vec::new();
    let mut merged: HashMap<String, EnrichedFinding> = HashMap::new();

    for item in items {
        let key = item
            .triage
            .as_ref()
            .map(|t| t.fingerprint.trim().to_ascii_lowercase())
            .filter(|fp| !fp.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "{}::{}",
                    item.finding.vuln_class.trim().to_ascii_lowercase(),
                    item.finding
                        .asset_id
                        .as_deref()
                        .unwrap_or("workspace")
                        .trim()
                        .to_ascii_lowercase()
                )
            });

        if let Some(existing) = merged.get_mut(&key) {
            if sev_weight(&item.finding.severity) > sev_weight(&existing.finding.severity) {
                existing.finding.severity = item.finding.severity.clone();
            }
            if let Some(new_cvss) = &item.cvss4 {
                let replace = existing
                    .cvss4
                    .as_ref()
                    .is_none_or(|cur| new_cvss.score > cur.score);
                if replace {
                    existing.cvss4 = Some(new_cvss.clone());
                }
            }
            if item.finding.status.eq_ignore_ascii_case("verified") {
                existing.finding.status = "verified".to_string();
            }
            for ev in &item.evidence {
                if !existing
                    .evidence
                    .iter()
                    .any(|e| e.traffic_id == ev.traffic_id && e.note == ev.note)
                {
                    existing.evidence.push(ev.clone());
                }
            }
        } else {
            order.push(key.clone());
            merged.insert(key, item.clone());
        }
    }

    order
        .into_iter()
        .filter_map(|k| merged.remove(&k))
        .collect()
}

fn sev_weight(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_cross_tool_findings_and_resolves_living_remediation() {
        let mk = |id: &str, sev: &str, traffic_id: i64| EnrichedFinding {
            finding: FindingRecord {
                id: id.to_string(),
                title: "Duplicate IDOR".to_string(),
                severity: sev.to_string(),
                vuln_class: "CWE-639".to_string(),
                status: "verified".to_string(),
                asset_id: Some("endpoint:/api/invoices/102".to_string()),
                traffic_id: Some(traffic_id),
                summary: "Cross-tenant read".to_string(),
                poc_script: None,
                created_at_ms: 1000,
            },
            triage: Some(FindingTriageRecord {
                finding_id: id.to_string(),
                fingerprint: "fp-idor-102".to_string(),
                poe_level: "L3".to_string(),
                triage_status: "confirmed".to_string(),
                verification_note: String::new(),
                updated_at_ms: 1000,
            }),
            evidence: vec![FindingEvidenceRecord {
                id: traffic_id,
                finding_id: id.to_string(),
                traffic_id,
                poe_level: "L3".to_string(),
                note: format!("Receipt #{traffic_id}"),
                created_at_ms: 1000,
            }],
            cvss4: None,
        };

        let deduped =
            deduplicate_enriched_findings(&[mk("F-1", "medium", 10), mk("F-2", "high", 11)]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].finding.severity, "high");
        assert_eq!(deduped[0].evidence.len(), 2);

        let rem = lookup_living_remediation("CWE-798");
        assert!(rem.remediation.contains("Agent Vault"));
    }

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
            cvss4: None,
        }];
        let csv = export_findings_csv(&enriched);
        assert!(csv.contains("f-1,IDOR on Invoice API,high,CWE-639,verified,confirmed,L3"));
        assert!(csv.contains("CVSS:4.0/"));
        let json_str = export_findings_json(&enriched);
        assert!(json_str.contains("penta.findings.v1"));
        assert!(json_str.contains("\"cvss4\""));
        let md = export_findings_markdown(&enriched);
        assert!(md.contains("Bound Traffic Evidence"));
        assert!(md.contains("CVSS v4.0:"));
        let sarif_str = export_findings_sarif(&enriched);
        let sarif: Value = serde_json::from_str(&sarif_str).unwrap_or(Value::Null);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"],
            "CWE-639"
        );
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["helpUri"],
            "https://cwe.mitre.org/data/definitions/639.html"
        );
        assert!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["help"]["markdown"]
                .as_str()
                .is_some_and(|m| m.contains("object ownership"))
        );
        assert_eq!(sarif["runs"][0]["results"][0]["ruleIndex"], 0);
        assert!(
            sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
                .as_str()
                .is_some_and(|h| h.ends_with(":1") && h.len() > 16)
        );
        assert!(
            sarif["runs"][0]["results"][0]["properties"]["cvss4_score"]
                .as_f64()
                .is_some_and(|s| s > 0.0 && s <= 10.0)
        );
    }

    #[test]
    fn parses_and_scores_first_cvss_v4_vectors_strictly() -> Result<(), Box<dyn std::error::Error>>
    {
        // Official FIRST CVSS v4.0 high-impact network base vector (score 9.3, Critical, CVSS-B)
        let crit = parse_and_score_cvss4(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        )?;
        assert_eq!(crit.score, 9.3);
        assert_eq!(crit.severity, "critical");
        assert_eq!(crit.nomenclature, "CVSS-B");

        // Zero-impact vector must score 0.0 (None)
        let none = parse_and_score_cvss4(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        )?;
        assert_eq!(none.score, 0.0);
        assert_eq!(none.severity, "none");

        // Threat metric (E:U) switches nomenclature to CVSS-BT and lowers score
        let threat = parse_and_score_cvss4(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U",
        )?;
        assert_eq!(threat.nomenclature, "CVSS-BT");
        assert!(threat.score < crit.score);

        // Strict validation rejects CVSS v3.1 prefix and missing mandatory metrics
        assert!(parse_and_score_cvss4("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").is_err());
        assert!(parse_and_score_cvss4("CVSS:4.0/AV:N/AC:L").is_err());
        assert!(parse_and_score_cvss4("not-a-vector").is_err());
        Ok(())
    }
}

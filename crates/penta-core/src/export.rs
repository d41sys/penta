//! Multi-format Finding exporters (`CSV`, `JSON`, `Markdown`, `SARIF 2.1.0`, `HTML`)
//! with FIRST CVSS v4.0 vector parsing/scoring, PoE levels, triage status,
//! fingerprints, Living Remediation guidance, retest history, bound traffic evidence,
//! and the universal Export Redaction Gate.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::fingerprint::{compute_finding_fingerprint, normalize_vuln_class};
use crate::store::{
    CoverageEntryRecord, FindingEvidenceRecord, FindingRecord, FindingRetestRecord,
    FindingTriageRecord, PassiveAlertRecord,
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

/// Alias for [`CvssV4Score`] representing a strictly validated FIRST CVSS v4.0 assessment.
pub type CvssV4Assessment = CvssV4Score;

const CVSS4_MANDATORY_BASE_METRICS: &[&str] = &[
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
];

/// Strictly validate a FIRST CVSS v4.0 vector string and compute its official MacroVector score
/// (`0.0–10.0`), qualitative severity rating, and FIRST Section 1.3 nomenclature
/// (`CVSS-B`, `CVSS-BT`, `CVSS-BE`, `CVSS-BTE`).
///
/// Rejects malformed prefixes, empty segments, duplicate metrics, missing mandatory Base metrics
/// (`AV`, `AC`, `AT`, `PR`, `UI`, `VC`, `VI`, `VA`, `SC`, `SI`, `SA`), unknown metrics, or
/// invalid metric values.
pub fn validate_cvss4_vector(vector_str: &str) -> Result<CvssV4Assessment, CvssV4Error> {
    let trimmed = vector_str.trim();
    let Some(body) = trimmed.strip_prefix("CVSS:4.0/") else {
        return Err(CvssV4Error::InvalidVector(
            "vector must start with 'CVSS:4.0/'".to_string(),
        ));
    };
    if body.is_empty() {
        return Err(CvssV4Error::InvalidVector(
            "vector contains no metrics".to_string(),
        ));
    }

    let mut seen: HashSet<&str> = HashSet::new();
    let mut has_threat = false;
    let mut has_environmental = false;
    for segment in body.split('/') {
        if segment.is_empty() {
            return Err(CvssV4Error::InvalidVector(
                "vector contains an empty metric segment".to_string(),
            ));
        }
        let Some((key, val)) = segment.split_once(':') else {
            return Err(CvssV4Error::InvalidVector(format!(
                "malformed metric segment '{segment}'"
            )));
        };
        if key.is_empty() || val.is_empty() || val.contains(':') {
            return Err(CvssV4Error::InvalidVector(format!(
                "malformed metric key/value '{segment}'"
            )));
        }
        if !seen.insert(key) {
            return Err(CvssV4Error::InvalidVector(format!(
                "duplicate CVSS v4.0 metric '{key}'"
            )));
        }
        if val != "X" {
            if key == "E" {
                has_threat = true;
            } else if matches!(
                key,
                "CR" | "IR"
                    | "AR"
                    | "MAV"
                    | "MAC"
                    | "MAT"
                    | "MPR"
                    | "MUI"
                    | "MVC"
                    | "MVI"
                    | "MVA"
                    | "MSC"
                    | "MSI"
                    | "MSA"
            ) {
                has_environmental = true;
            }
        }
    }

    for &mandatory in CVSS4_MANDATORY_BASE_METRICS {
        if !seen.contains(mandatory) {
            return Err(CvssV4Error::InvalidVector(format!(
                "missing mandatory CVSS v4.0 Base metric '{mandatory}'"
            )));
        }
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
    let nomenclature = match (has_threat, has_environmental) {
        (false, false) => "CVSS-B",
        (true, false) => "CVSS-BT",
        (false, true) => "CVSS-BE",
        (true, true) => "CVSS-BTE",
    };
    Ok(CvssV4Score {
        vector: parsed.to_string(),
        score: score_val,
        severity: severity.to_string(),
        nomenclature: nomenclature.to_string(),
    })
}

/// Strictly parse and validate a FIRST CVSS v4.0 vector string and compute its numeric score (`0.0–10.0`).
///
/// Rejects malformed prefixes, duplicate metrics, missing mandatory Base metrics (`AV`, `AC`, `AT`,
/// `PR`, `UI`, `VC`, `VI`, `VA`, `SC`, `SI`, `SA`), unknown metrics, or invalid metric values.
pub fn parse_and_score_cvss4(vector_str: &str) -> Result<CvssV4Score, CvssV4Error> {
    validate_cvss4_vector(vector_str)
}

/// Return a canonical, FIRST-validated CVSS v4.0 base vector string for a vulnerability class
/// (falling back to a severity-calibrated vector when the class is unmapped).
#[must_use]
pub fn default_cvss4_vector(vuln_class: &str, severity: &str) -> &'static str {
    let key = normalize_vuln_class(vuln_class).to_ascii_uppercase();
    match key.as_str() {
        // OS Command Injection (full vulnerable + subsequent system compromise)
        "CWE-78" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        // Code Injection
        "CWE-94" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N",
        // Command Injection
        "CWE-77" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L",
        // SQL Injection
        "CWE-89" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        // Deserialization of Untrusted Data
        "CWE-502" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        // Use of Hard-coded Credentials / Exposed Secrets
        "CWE-798" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N",
        // Improper Verification of Cryptographic Signature (JWT / signature bypass)
        "CWE-347" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        // Improper Authentication
        "CWE-287" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        // Improper Restriction of XML External Entity Reference (XXE)
        "CWE-611" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:L/SC:L/SI:N/SA:N",
        // Path Traversal
        "CWE-22" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        // Server-Side Request Forgery (SSRF)
        "CWE-918" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:L/SA:N",
        // Authorization Bypass Through User-Controlled Key (IDOR / BOLA)
        "CWE-639" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
        // Race Condition / TOCTOU (Attack Requirements Present)
        "CWE-362" => "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:N/VI:H/VA:L/SC:N/SI:N/SA:N",
        // Exposure of Sensitive Information to an Unauthorized Actor
        "CWE-200" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        // Cross-Site Scripting (XSS)
        "CWE-79" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        _ => match severity.trim().to_ascii_lowercase().as_str() {
            "critical" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "high" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            "medium" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
            "low" => "CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            _ => "CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        },
    }
}

/// Derive a canonical, FIRST-validated CVSS v4.0 base vector and numeric score for a finding
/// when an explicit operator-supplied vector is not already attached.
#[must_use]
pub fn default_cvss4_for_finding(vuln_class: &str, severity: &str) -> CvssV4Score {
    let vector = default_cvss4_vector(vuln_class, severity);
    validate_cvss4_vector(vector).unwrap_or_else(|_| CvssV4Score {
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retests: Vec<FindingRetestRecord>,
}

impl EnrichedFinding {
    /// Validate and attach an explicit FIRST CVSS v4.0 vector and computed score to this finding.
    pub fn with_cvss4_vector(mut self, vector_str: &str) -> Result<Self, CvssV4Error> {
        self.cvss4 = Some(parse_and_score_cvss4(vector_str)?);
        Ok(self)
    }

    /// Attach persisted retest history records to this enriched finding.
    #[must_use]
    pub fn with_retests(mut self, retests: Vec<FindingRetestRecord>) -> Self {
        self.retests = retests;
        self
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
    enrich_findings_with_retests(findings, triages, evidence, &[])
}

/// Merge raw findings with triage metadata, bound traffic evidence links, retest history, and CVSS v4.0 scores.
#[must_use]
pub fn enrich_findings_with_retests(
    findings: &[FindingRecord],
    triages: &[FindingTriageRecord],
    evidence: &[FindingEvidenceRecord],
    retests: &[FindingRetestRecord],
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
    let mut retest_map: HashMap<&str, Vec<FindingRetestRecord>> = HashMap::new();
    for rt in retests {
        retest_map
            .entry(rt.finding_id.as_str())
            .or_default()
            .push(rt.clone());
    }
    findings
        .iter()
        .map(|f| EnrichedFinding {
            finding: f.clone(),
            triage: triage_map.get(f.id.as_str()).copied().cloned(),
            evidence: ev_map.remove(f.id.as_str()).unwrap_or_default(),
            cvss4: Some(default_cvss4_for_finding(&f.vuln_class, &f.severity)),
            retests: retest_map.remove(f.id.as_str()).unwrap_or_default(),
        })
        .collect()
}

/// Export enriched findings as RFC 4180 CSV (automatically deduplicated).
#[must_use]
pub fn export_findings_csv(items: &[EnrichedFinding]) -> String {
    let deduped = deduplicate_enriched_findings(items);
    let mut out = String::from(
        "id,title,severity,vuln_class,status,triage_status,poe_level,asset_id,traffic_id,evidence_count,fingerprint,cvss4_score,cvss4_vector,summary\n",
    );
    for item in &deduped {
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

/// Export enriched findings as structured pretty JSON (automatically deduplicated).
#[must_use]
pub fn export_findings_json(items: &[EnrichedFinding]) -> String {
    let deduped = deduplicate_enriched_findings(items);
    let enriched: Vec<EnrichedFinding> = deduped
        .into_iter()
        .map(|mut item| {
            if item.cvss4.is_none() {
                item.cvss4 = Some(item.resolved_cvss4());
            }
            item
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "schema": "penta.findings.v1",
        "count": enriched.len(),
        "findings": enriched,
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

/// Export enriched findings as a clean Markdown report (automatically deduplicated,
/// with Living Findings Library remediation and retest history).
#[must_use]
pub fn export_findings_markdown(items: &[EnrichedFinding]) -> String {
    let deduped = deduplicate_enriched_findings(items);
    let mut out = String::from("# Penta Security Findings Report\n\n");
    out.push_str(&format!("Total findings: **{}**\n\n", deduped.len()));
    for item in &deduped {
        let f = &item.finding;
        let triage = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let cvss = item.resolved_cvss4();
        let rem = lookup_living_remediation(&f.vuln_class);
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
        if let Some(poc) = f
            .poc_script
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push_str(&format!("### Proof of Concept\n\n```bash\n{poc}\n```\n\n"));
        }
        out.push_str(&format!(
            "### Remediation ({})\n\n{}\n\n- **Verification:** {}\n- **Standards:** {}\n\n",
            rem.vuln_class,
            rem.remediation,
            rem.verification_step,
            rem.standard_refs.join(", ")
        ));
        if !item.retests.is_empty() {
            out.push_str("### Retest History\n\n");
            for rt in &item.retests {
                let status_str = rt
                    .status_code
                    .map_or_else(String::new, |code| format!(" (HTTP {code})"));
                let summary_str = if rt.summary.trim().is_empty() {
                    String::new()
                } else {
                    format!(" — {}", rt.summary.trim())
                };
                out.push_str(&format!(
                    "- **{}**{} @ `{}`{}\n",
                    rt.verdict, status_str, rt.timestamp_ms, summary_str
                ));
            }
            out.push('\n');
        }
    }
    out
}

/// Build a strict OASIS SARIF 2.1.0 & GitHub Code Scanning-compatible JSON `Value`, populating
/// `taxonomies` (MITRE CWE 4.16), `automationDetails`, `invocations`, `tool.driver.semanticVersion`,
/// deduplicated `tool.driver.rules` (with CWE `relationships`, max `security-severity`, and
/// `LivingRemediation` help text), `ruleIndex`, `taxa`, `rank` (`0.0..=100.0`), `suppressions`,
/// RFC 3986 relative `artifactLocation.uri`, chronological `codeFlows`, CVSS v4.0 properties,
/// retest history, and `partialFingerprints.primaryLocationLineHash`.
#[must_use]
pub fn export_findings_sarif_value(items: &[EnrichedFinding]) -> Value {
    let deduped = deduplicate_enriched_findings(items);
    let mut rule_indices: HashMap<String, usize> = HashMap::new();
    let mut rule_max_scores: Vec<f64> = Vec::new();
    let mut rule_max_levels: Vec<&'static str> = Vec::new();
    let mut rules: Vec<Value> = Vec::new();
    let mut cwe_taxon_indices: HashMap<String, usize> = HashMap::new();
    let mut cwe_taxa: Vec<Value> = Vec::new();
    let mut results: Vec<Value> = Vec::with_capacity(deduped.len());

    for item in &deduped {
        let f = &item.finding;
        let level = sarif_level(&f.severity);
        let cvss = item.resolved_cvss4();
        let rule_id = canonical_sarif_rule_id(&f.vuln_class);

        let taxon_ref = if let Some(num) = cwe_digits(&rule_id) {
            let taxon_idx = if let Some(&idx) = cwe_taxon_indices.get(&rule_id) {
                idx
            } else {
                let idx = cwe_taxa.len();
                cwe_taxon_indices.insert(rule_id.clone(), idx);
                cwe_taxa.push(build_cwe_taxon_descriptor(&rule_id, num));
                idx
            };
            Some(sarif_cwe_taxon_ref(&rule_id, taxon_idx))
        } else {
            None
        };

        let rule_index = if let Some(&idx) = rule_indices.get(&rule_id) {
            if cvss.score > rule_max_scores[idx] {
                rule_max_scores[idx] = cvss.score;
                if let Some(props) = rules[idx]
                    .get_mut("properties")
                    .and_then(Value::as_object_mut)
                {
                    props.insert(
                        "security-severity".to_string(),
                        json!(format!("{:.1}", cvss.score)),
                    );
                    props.insert("cvss4_vector".to_string(), json!(cvss.vector));
                }
            }
            if sarif_level_rank(level) > sarif_level_rank(rule_max_levels[idx]) {
                rule_max_levels[idx] = level;
                if let Some(cfg) = rules[idx]
                    .get_mut("defaultConfiguration")
                    .and_then(Value::as_object_mut)
                {
                    cfg.insert("level".to_string(), json!(level));
                }
            }
            idx
        } else {
            let idx = rules.len();
            rule_indices.insert(rule_id.clone(), idx);
            rule_max_scores.push(cvss.score);
            rule_max_levels.push(level);
            rules.push(build_sarif_rule(&rule_id, level, &cvss, taxon_ref.as_ref()));
            idx
        };

        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let triage = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let artifact_uri = normalize_sarif_artifact_uri(f.asset_id.as_deref());
        let primary_hash = compute_primary_location_line_hash(item, &rule_id, &artifact_uri);
        let rank = ((cvss.score * 100.0).round() / 10.0).clamp(0.0, 100.0);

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

        let mut result_obj = json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": level,
            "rank": rank,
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
                "retest_count": item.retests.len(),
                "retests": item.retests,
                "security-severity": format!("{:.1}", cvss.score),
                "cvss4_score": cvss.score,
                "cvss4_vector": cvss.vector,
                "cvss4_nomenclature": cvss.nomenclature,
                "poc": f.poc_script
            }
        });

        if let Some(obj) = result_obj.as_object_mut() {
            if let Some(tref) = taxon_ref {
                obj.insert("taxa".to_string(), json!([tref]));
            }
            if let Some(suppressions) = sarif_suppression_for_triage(item.triage.as_ref()) {
                obj.insert("suppressions".to_string(), suppressions);
            }
            if let Some(code_flows) = build_sarif_code_flows(item, &artifact_uri) {
                obj.insert("codeFlows".to_string(), code_flows);
            }
        }

        results.push(result_obj);
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "automationDetails": {
                "id": "penta/security-assessment"
            },
            "invocations": [{
                "executionSuccessful": true
            }],
            "tool": {
                "driver": {
                    "name": "Penta",
                    "version": env!("CARGO_PKG_VERSION"),
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/d41sys/penta",
                    "rules": rules
                }
            },
            "taxonomies": [{
                "name": "CWE",
                "version": "4.16",
                "informationUri": "https://cwe.mitre.org/",
                "isComprehensive": false,
                "taxa": cwe_taxa
            }],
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

fn sarif_level_rank(level: &str) -> u8 {
    match level {
        "error" => 3,
        "warning" => 2,
        _ => 1,
    }
}

fn canonical_sarif_rule_id(vuln_class: &str) -> String {
    let trimmed = vuln_class.trim();
    if trimmed.is_empty() {
        return "PENTA-UNCLASSIFIED".to_string();
    }
    let normalized = normalize_vuln_class(trimmed);
    if cwe_digits(&normalized).is_some() {
        return normalized.to_ascii_uppercase();
    }
    trimmed.to_ascii_uppercase()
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

fn cwe_taxon_name(cwe_id: &str) -> &'static str {
    match cwe_id {
        "CWE-22" => {
            "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"
        }
        "CWE-77" => {
            "Improper Neutralization of Special Elements used in a Command ('Command Injection')"
        }
        "CWE-78" => {
            "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"
        }
        "CWE-79" => {
            "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"
        }
        "CWE-89" => {
            "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"
        }
        "CWE-94" => "Improper Control of Generation of Code ('Code Injection')",
        "CWE-200" => "Exposure of Sensitive Information to an Unauthorized Actor",
        "CWE-285" => "Improper Authorization",
        "CWE-287" => "Improper Authentication",
        "CWE-347" => "Improper Verification of Cryptographic Signature",
        "CWE-352" => "Cross-Site Request Forgery (CSRF)",
        "CWE-362" => {
            "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')"
        }
        "CWE-502" => "Deserialization of Untrusted Data",
        "CWE-601" => "URL Redirection to Untrusted Site ('Open Redirect')",
        "CWE-611" => "Improper Restriction of XML External Entity Reference",
        "CWE-639" => "Authorization Bypass Through User-Controlled Key",
        "CWE-798" => "Use of Hard-coded Credentials",
        "CWE-918" => "Server-Side Request Forgery (SSRF)",
        "CWE-942" => "Permissive Cross-domain Policy with Untrusted Domains",
        "CWE-1236" => "Improper Neutralization of Formula Elements in a CSV File",
        "CWE-1336" => "Improper Neutralization of Special Elements Used in a Template Engine",
        _ => "Common Weakness Enumeration",
    }
}

fn build_cwe_taxon_descriptor(cwe_id: &str, num: &str) -> Value {
    let name = cwe_taxon_name(cwe_id);
    json!({
        "id": cwe_id,
        "name": name,
        "shortDescription": {
            "text": name
        },
        "helpUri": format!("https://cwe.mitre.org/data/definitions/{num}.html")
    })
}

fn sarif_cwe_taxon_ref(cwe_id: &str, taxon_index: usize) -> Value {
    json!({
        "id": cwe_id,
        "index": taxon_index,
        "toolComponent": {
            "name": "CWE",
            "index": 0
        }
    })
}

fn sarif_suppression_for_triage(triage: Option<&FindingTriageRecord>) -> Option<Value> {
    let record = triage?;
    let status = record.triage_status.trim().to_ascii_lowercase();
    if !matches!(
        status.as_str(),
        "false_positive" | "duplicate" | "ignored" | "wont_fix"
    ) {
        return None;
    }
    let note = record.verification_note.trim();
    let justification = if note.is_empty() {
        format!("Suppressed by operator triage status: {status}")
    } else {
        format!("Triaged as {status}: {note}")
    };
    Some(json!([{
        "kind": "external",
        "status": "accepted",
        "justification": justification
    }]))
}

fn build_sarif_code_flows(item: &EnrichedFinding, artifact_uri: &str) -> Option<Value> {
    if item.evidence.is_empty() && item.retests.is_empty() {
        return None;
    }

    struct TraceStep {
        timestamp_ms: i64,
        kind_order: u8,
        id: i64,
        message: String,
        kind_tag: &'static str,
        importance: &'static str,
    }

    let mut steps: Vec<TraceStep> = Vec::with_capacity(item.evidence.len() + item.retests.len());
    for ev in &item.evidence {
        let note = ev.note.trim();
        let message = if note.is_empty() {
            format!("Traffic evidence #{} (PoE {})", ev.traffic_id, ev.poe_level)
        } else {
            format!(
                "Traffic evidence #{} (PoE {}): {note}",
                ev.traffic_id, ev.poe_level
            )
        };
        let importance = if ev.poe_level.eq_ignore_ascii_case("L3") {
            "essential"
        } else {
            "important"
        };
        steps.push(TraceStep {
            timestamp_ms: ev.created_at_ms,
            kind_order: 0,
            id: ev.id,
            message,
            kind_tag: "evidence",
            importance,
        });
    }

    for rt in &item.retests {
        let status_part = rt
            .status_code
            .map_or_else(String::new, |code| format!(" (HTTP {code})"));
        let summary = rt.summary.trim();
        let summary_part = if summary.is_empty() {
            String::new()
        } else {
            format!(": {summary}")
        };
        let message = format!(
            "Retest verdict '{}'{} @ {}ms{}",
            rt.verdict, status_part, rt.timestamp_ms, summary_part
        );
        steps.push(TraceStep {
            timestamp_ms: rt.timestamp_ms,
            kind_order: 1,
            id: rt.id,
            message,
            kind_tag: "verification",
            importance: "essential",
        });
    }

    steps.sort_by_key(|s| (s.timestamp_ms, s.kind_order, s.id));

    let locations: Vec<Value> = steps
        .into_iter()
        .enumerate()
        .map(|(idx, step)| {
            json!({
                "executionOrder": idx + 1,
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": artifact_uri
                        },
                        "region": {
                            "startLine": 1
                        }
                    },
                    "message": {
                        "text": step.message
                    }
                },
                "kinds": [step.kind_tag],
                "importance": step.importance
            })
        })
        .collect();

    Some(json!([{
        "message": {
            "text": "Chronological evidence and retest verification trace"
        },
        "threadFlows": [{
            "id": "verification-trace",
            "locations": locations
        }]
    }]))
}

/// Normalize a finding `asset_id` into an RFC 3986-compliant relative URI suitable for SARIF 2.1.0
/// `artifactLocation.uri` (§3.4.3): strips internal `endpoint:`/`origin:`/`service:` prefixes and
/// URL schemes, collapses slashes, neutralizes dot-segments, and percent-encodes spaces, colons,
/// and other non-unreserved characters so no invalid scheme or unescaped colon is ever emitted.
#[must_use]
pub fn normalize_sarif_artifact_uri(asset_id: Option<&str>) -> String {
    let raw = asset_id.map_or("", str::trim);
    if raw.is_empty() {
        return "workspace".to_string();
    }

    let (prefix_segments, rest): (&[&str], &str) =
        if let Some(r) = strip_ascii_prefix_ci(raw, "endpoint:ffuf:") {
            (&["endpoints", "ffuf"], r)
        } else if let Some(r) = strip_ascii_prefix_ci(raw, "endpoint:") {
            (&["endpoints"], r)
        } else if let Some(r) = strip_ascii_prefix_ci(raw, "origin:") {
            (&["origins"], r)
        } else if let Some(r) = strip_ascii_prefix_ci(raw, "service:") {
            (&["services"], r)
        } else if let Some(r) = strip_known_url_scheme(raw) {
            (&["origins"], r)
        } else {
            (&[], raw)
        };

    let stripped = strip_known_url_scheme(rest).unwrap_or(rest);
    let mut segments: Vec<String> = prefix_segments.iter().map(|s| (*s).to_string()).collect();
    for seg in stripped.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        let encoded = match seg {
            "." => "%2E".to_string(),
            ".." => "%2E%2E".to_string(),
            other => percent_encode_all_reserved(other, true),
        };
        if !encoded.is_empty() {
            segments.push(encoded);
        }
    }

    if segments.is_empty() {
        "workspace".to_string()
    } else {
        segments.join("/")
    }
}

fn strip_ascii_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn strip_known_url_scheme(input: &str) -> Option<&str> {
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if let Some(rest) = strip_ascii_prefix_ci(input, scheme) {
            return Some(rest);
        }
    }
    None
}

fn build_sarif_rule(
    rule_id: &str,
    default_level: &str,
    cvss: &CvssV4Score,
    taxon_ref: Option<&Value>,
) -> Value {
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

    let mut rule = json!({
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
    });

    if let Some(tref) = taxon_ref
        && let Some(obj) = rule.as_object_mut()
    {
        obj.insert(
            "relationships".to_string(),
            json!([{
                "target": tref,
                "kinds": ["superset"]
            }]),
        );
    }

    rule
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

/// Escape a CSV field per RFC 4180 while neutralizing OWASP CWE-1236 spreadsheet formula
/// injection triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, or leading whitespace followed by those
/// triggers) without corrupting plain negative decimal numbers.
#[must_use]
pub fn csv_escape(raw: &str) -> String {
    if needs_csv_formula_neutralization(raw) {
        return format!("\"'{}\"", raw.replace('"', "\"\""));
    }
    if raw.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_string()
    }
}

fn needs_csv_formula_neutralization(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if raw.starts_with(['\t', '\r']) {
        return true;
    }
    let trimmed = raw.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with(['=', '+', '@']) {
        return true;
    }
    if trimmed.starts_with('-') {
        return !is_plain_negative_number(raw);
    }
    false
}

fn is_plain_negative_number(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    if let Some((int_part, frac_part)) = rest.split_once('.') {
        !int_part.is_empty()
            && int_part.bytes().all(|b| b.is_ascii_digit())
            && !frac_part.is_empty()
            && frac_part.bytes().all(|b| b.is_ascii_digit())
    } else {
        rest.bytes().all(|b| b.is_ascii_digit())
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
/// with an inline SVG severity distribution chart, PoE quality badges, Living Remediation guidance,
/// retest history, coverage summary, passive alert count, and bound HTTP evidence.
#[must_use]
pub fn export_executive_report_html(
    workspace_name: &str,
    items: &[EnrichedFinding],
    coverage: &[CoverageEntryRecord],
    passive_alerts: &[PassiveAlertRecord],
) -> String {
    let deduped = deduplicate_enriched_findings(items);
    let active_findings: Vec<&EnrichedFinding> = deduped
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
        let rem = lookup_living_remediation(&f.vuln_class);
        let ev_ids: Vec<String> = item
            .evidence
            .iter()
            .map(|e| format!("#{} ({})", e.traffic_id, html_escape(&e.poe_level)))
            .collect();
        let retest_block = if item.retests.is_empty() {
            String::new()
        } else {
            let entries: String = item
                .retests
                .iter()
                .map(|rt| {
                    let code = rt
                        .status_code
                        .map_or_else(String::new, |c| format!(" (HTTP {c})"));
                    let note = if rt.summary.trim().is_empty() {
                        String::new()
                    } else {
                        format!(" &mdash; {}", html_escape(rt.summary.trim()))
                    };
                    format!(
                        "<li><strong>{verdict}</strong>{code} @ <code>{ts}</code>{note}</li>",
                        verdict = html_escape(&rt.verdict),
                        ts = rt.timestamp_ms,
                    )
                })
                .collect();
            format!(
                "<div class=\"retests\"><strong>Retest History</strong><ul>{entries}</ul></div>"
            )
        };
        finding_rows.push_str(&format!(
            "<article class=\"card\">
              <div class=\"meta\">
                <span class=\"badge sev-{sev_lc}\">{sev}</span>
                <span class=\"badge\">CVSS 4.0 {cvss_score:.1}</span>
                <span class=\"badge\">{vuln}</span>
                <span class=\"badge\">PoE {poe}</span>
                <span class=\"badge\">{triage}</span>
                <span class=\"badge\">{status}</span>
              </div>
              <h3>{title}</h3>
              <p>{summary}</p>
              <div class=\"sub\">Asset: <code>{asset}</code> &bull; Bound traffic: {ev}</div>
              <div class=\"remediation\">
                <strong>Remediation ({rem_class}):</strong> {rem_text}<br />
                <span class=\"sub\"><strong>Verification:</strong> {rem_verify} &bull; <strong>Standards:</strong> {rem_refs}</span>
              </div>
              {retest_block}
            </article>",
            sev_lc = html_escape(&f.severity.to_ascii_lowercase()),
            sev = html_escape(&f.severity.to_ascii_uppercase()),
            cvss_score = cvss.score,
            vuln = html_escape(&f.vuln_class),
            poe = html_escape(poe),
            triage = html_escape(triage),
            status = html_escape(&f.status),
            title = html_escape(&f.title),
            summary = html_escape(&f.summary),
            asset = html_escape(f.asset_id.as_deref().unwrap_or("workspace")),
            ev = if ev_ids.is_empty() {
                "None".to_string()
            } else {
                ev_ids.join(", ")
            },
            rem_class = html_escape(&rem.vuln_class),
            rem_text = html_escape(&rem.remediation),
            rem_verify = html_escape(&rem.verification_step),
            rem_refs = html_escape(&rem.standard_refs.join(", ")),
            retest_block = retest_block,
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
  .remediation {{ margin-top: 10px; padding: 8px 10px; background: #f8fafc; border-left: 3px solid #2563eb; font-size: 13px; }}
  .retests {{ margin-top: 8px; font-size: 12px; }}
  .retests ul {{ margin: 4px 0 0 18px; padding: 0; }}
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
        excluded = deduped.len().saturating_sub(active_findings.len()),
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
    let key = normalize_vuln_class(vuln_class).to_ascii_uppercase();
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
        "CWE-78" | "CWE-77" => LivingRemediation {
            vuln_class: key,
            standard_refs: vec![
                "OWASP WSTG-INPV-12".to_string(),
                "OWASP ASVS v5.0 V5".to_string(),
            ],
            remediation: "Eliminate shell invocation in favor of parameterized OS APIs with explicit argument arrays, strict allowlist validation, and minimal process privileges.".to_string(),
            verification_step: "Replay command separator payloads (`;`, `|`, `$()`) and confirm no command execution occurs.".to_string(),
        },
        "CWE-22" => LivingRemediation {
            vuln_class: "CWE-22".to_string(),
            standard_refs: vec![
                "OWASP WSTG-ATHZ-01".to_string(),
                "OWASP ASVS v5.0 V12".to_string(),
            ],
            remediation: "Resolve and canonicalize file paths against a fixed base directory, reject traversal components and symlinks outside the root, and prefer opaque file identifiers.".to_string(),
            verification_step: "Replay encoded and nested `../` traversal payloads and verify strict rejection (HTTP 400/403).".to_string(),
        },
        "CWE-287" => LivingRemediation {
            vuln_class: "CWE-287".to_string(),
            standard_refs: vec![
                "OWASP WSTG-ATHN-01".to_string(),
                "OWASP ASVS v5.0 V2".to_string(),
                "NIST SP 800-63B".to_string(),
            ],
            remediation: "Enforce centralized, fail-closed authentication verification on every protected route, use constant-time credential comparison, and rotate compromised session tokens.".to_string(),
            verification_step: "Replay requests without valid credentials or with forged/expired tokens and confirm HTTP 401.".to_string(),
        },
        "CWE-362" => LivingRemediation {
            vuln_class: "CWE-362".to_string(),
            standard_refs: vec![
                "OWASP WSTG-BUSL-01".to_string(),
                "OWASP ASVS v5.0 V11".to_string(),
            ],
            remediation: "Enforce atomic database transactions with unique constraints or serializable/row-level locks (`SELECT ... FOR UPDATE`) and idempotency keys on state-mutating operations.".to_string(),
            verification_step: "Replay a synchronized parallel burst against the target endpoint and confirm the state transition executes at most once.".to_string(),
        },
        "CWE-502" => LivingRemediation {
            vuln_class: "CWE-502".to_string(),
            standard_refs: vec![
                "OWASP ASVS v5.0 V5".to_string(),
                "OWASP Deserialization Cheat Sheet".to_string(),
            ],
            remediation: "Avoid deserializing untrusted binary/polymorphic object graphs; use strict schema-validated data formats (JSON) with explicit type allowlists and integrity signatures.".to_string(),
            verification_step: "Submit a malformed or gadget-bearing serialized payload and verify strict schema rejection without side effects.".to_string(),
        },
        "CWE-611" => LivingRemediation {
            vuln_class: "CWE-611".to_string(),
            standard_refs: vec![
                "OWASP WSTG-INPV-07".to_string(),
                "OWASP ASVS v5.0 V5".to_string(),
            ],
            remediation: "Disable DTD processing and external entity resolution in all XML parsers, and reject documents containing `DOCTYPE` declarations.".to_string(),
            verification_step: "Submit an XML payload with external `SYSTEM` entity declarations and confirm the parser rejects it without local file read or outbound callbacks.".to_string(),
        },
        "CWE-94" => LivingRemediation {
            vuln_class: "CWE-94".to_string(),
            standard_refs: vec![
                "OWASP WSTG-INPV-11".to_string(),
                "OWASP ASVS v5.0 V5".to_string(),
            ],
            remediation: "Never pass untrusted input into dynamic code evaluation (`eval`, template engines, scripting runtimes); replace with static dispatch or sandboxed declarative expressions.".to_string(),
            verification_step: "Replay code evaluation probes and verify inputs are treated strictly as inert data.".to_string(),
        },
        "CWE-200" => LivingRemediation {
            vuln_class: "CWE-200".to_string(),
            standard_refs: vec![
                "OWASP WSTG-INFO-05".to_string(),
                "OWASP ASVS v5.0 V7/V14".to_string(),
            ],
            remediation: "Remove sensitive fields, stack traces, and internal metadata from responses, enforce strict response DTO allowlists, and apply Cache-Control: no-store on sensitive endpoints.".to_string(),
            verification_step: "Re-request the affected endpoint and verify sensitive attributes and debug artifacts are absent.".to_string(),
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
/// triage fingerprint (or canonical `compute_finding_fingerprint` fallback), keeping the highest
/// severity, CVSS v4.0 score, lifecycle status, PoE level (`L1 < L2 < L3`), and triage status while
/// merging all distinct bound evidence receipts, verification notes, and retest history.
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
                let asset = item.finding.asset_id.as_deref().unwrap_or("");
                let endpoint = item
                    .finding
                    .asset_id
                    .as_deref()
                    .unwrap_or(item.finding.title.as_str());
                compute_finding_fingerprint(&item.finding.vuln_class, asset, endpoint)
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
            if finding_status_rank(&item.finding.status)
                > finding_status_rank(&existing.finding.status)
            {
                existing.finding.status = item.finding.status.clone();
            }
            if existing.finding.poc_script.is_none() && item.finding.poc_script.is_some() {
                existing.finding.poc_script = item.finding.poc_script.clone();
            }
            match (&mut existing.triage, &item.triage) {
                (Some(cur), Some(inc)) => {
                    if cur.fingerprint.trim().is_empty() && !inc.fingerprint.trim().is_empty() {
                        cur.fingerprint = inc.fingerprint.clone();
                    }
                    if poe_rank(&inc.poe_level) > poe_rank(&cur.poe_level) {
                        cur.poe_level = inc.poe_level.clone();
                    }
                    if triage_status_rank(&inc.triage_status)
                        > triage_status_rank(&cur.triage_status)
                    {
                        cur.triage_status = inc.triage_status.clone();
                    }
                    merge_distinct_note(&mut cur.verification_note, &inc.verification_note);
                    cur.updated_at_ms = cur.updated_at_ms.max(inc.updated_at_ms);
                }
                (None, Some(inc)) => {
                    existing.triage = Some(inc.clone());
                }
                _ => {}
            }
            for ev in &item.evidence {
                if !existing.evidence.iter().any(|e| {
                    e.traffic_id == ev.traffic_id
                        && e.poe_level.eq_ignore_ascii_case(&ev.poe_level)
                        && e.note == ev.note
                }) {
                    existing.evidence.push(ev.clone());
                }
            }
            for rt in &item.retests {
                if !existing.retests.iter().any(|r| {
                    r.id == rt.id
                        && r.timestamp_ms == rt.timestamp_ms
                        && r.verdict == rt.verdict
                        && r.summary == rt.summary
                }) {
                    existing.retests.push(rt.clone());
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

fn poe_rank(level: &str) -> u8 {
    match level.trim().to_ascii_uppercase().as_str() {
        "L3" => 3,
        "L2" => 2,
        "L1" => 1,
        _ => 0,
    }
}

fn triage_status_rank(status: &str) -> u8 {
    match status.trim().to_ascii_lowercase().as_str() {
        "confirmed" => 5,
        "triaged" | "in_review" => 4,
        "pending" | "open" | "candidate" => 3,
        "ignored" | "wont_fix" => 2,
        "duplicate" => 1,
        "false_positive" => 0,
        _ => 2,
    }
}

fn finding_status_rank(status: &str) -> u8 {
    match status.trim().to_ascii_lowercase().as_str() {
        "verified" => 3,
        "fixed" => 2,
        "candidate" => 1,
        _ => 0,
    }
}

fn merge_distinct_note(existing: &mut String, incoming: &str) {
    let inc = incoming.trim();
    if inc.is_empty() {
        return;
    }
    let cur = existing.trim();
    if cur.is_empty() {
        *existing = inc.to_string();
    } else if !cur.contains(inc) {
        existing.push_str("; ");
        existing.push_str(inc);
    }
}

/// Pluggable universal report/artifact export redaction gate.
///
/// Implemented by [`ExportRedactionGate`] as well as any plain `Fn(&str) -> String` closure.
pub trait ExportRedactor {
    /// Scrub sensitive secrets and PII from `input`, returning `(redacted_text, replacement_count)`.
    fn redact(&self, input: &str) -> (String, usize);

    /// Scrub sensitive secrets and PII from potentially non-UTF-8 binary payloads
    /// (such as decoded HAR 1.2 base64 response bodies).
    fn redact_bytes(&self, input: &[u8]) -> (Vec<u8>, usize) {
        if let Ok(text) = std::str::from_utf8(input) {
            let (redacted, count) = self.redact(text);
            return (redacted.into_bytes(), count);
        }
        redact_binary_ascii_runs(input, |run| self.redact(run))
    }
}

impl<F> ExportRedactor for F
where
    F: Fn(&str) -> String,
{
    fn redact(&self, input: &str) -> (String, usize) {
        let out = self(input);
        let changed = usize::from(out != input);
        (out, changed)
    }
}

/// Built-in Universal Export Redaction Gate scrubbing known vault secret values (in raw,
/// uppercase/lowercase URL-encoded, Base64 standard/unpadded/URL-safe, and HTML-escaped forms)
/// alongside high-confidence secrets & PII patterns (AWS keys, GitHub/GitLab/Stripe/Slack/GCP
/// tokens, Bearer/JWT tokens, PEM private keys, Luhn-validated PANs, US SSNs, and Mod-97 IBANs).
#[derive(Clone, Default)]
pub struct ExportRedactionGate {
    known_secrets: Vec<Vec<u8>>,
}

impl fmt::Debug for ExportRedactionGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportRedactionGate")
            .field("known_secret_count", &self.known_secrets.len())
            .finish()
    }
}

impl Drop for ExportRedactionGate {
    fn drop(&mut self) {
        for secret in &mut self.known_secrets {
            secret.fill(0);
            std::hint::black_box(secret.as_slice());
        }
    }
}

impl ExportRedactionGate {
    #[must_use]
    pub fn new() -> Self {
        Self {
            known_secrets: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_known_secrets<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let known_secrets = secrets
            .into_iter()
            .map(|s| s.into().into_bytes())
            .filter(|b| b.len() >= 4)
            .collect();
        Self { known_secrets }
    }

    fn known_secret_needles(&self) -> Vec<String> {
        let mut needles = Vec::new();
        for raw_bytes in &self.known_secrets {
            if raw_bytes.len() < 4 {
                continue;
            }
            if let Ok(raw) = std::str::from_utf8(raw_bytes) {
                needles.push(raw.to_string());
                let url_upper = percent_encode_all_reserved(raw, true);
                if url_upper != raw {
                    needles.push(url_upper);
                }
                let url_lower = percent_encode_all_reserved(raw, false);
                if url_lower != raw {
                    needles.push(url_lower);
                }
                let html_esc = html_escape(raw);
                if html_esc != raw {
                    needles.push(html_esc);
                }
            }
            for b64 in [
                STANDARD.encode(raw_bytes),
                STANDARD_NO_PAD.encode(raw_bytes),
                URL_SAFE.encode(raw_bytes),
                URL_SAFE_NO_PAD.encode(raw_bytes),
            ] {
                if b64.len() >= 6 {
                    needles.push(b64);
                }
            }
        }
        // Replace longest forms first so padded encodings do not leave trailing `=` artifacts.
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles.dedup();
        needles
    }
}

impl ExportRedactor for ExportRedactionGate {
    fn redact(&self, input: &str) -> (String, usize) {
        if input.is_empty() {
            return (String::new(), 0);
        }
        let mut out = input.to_string();
        let mut count = 0usize;

        for needle in self.known_secret_needles() {
            if out.contains(&needle) {
                let hits = out.matches(&needle).count();
                out = out.replace(&needle, "[REDACTED:VAULT-SECRET]");
                count += hits;
            }
        }

        let (s, c) = redact_pem_private_keys(&out);
        out = s;
        count += c;

        let (s, c) = redact_aws_keys(&out);
        out = s;
        count += c;

        let (s, c) = redact_github_tokens(&out);
        out = s;
        count += c;

        let (s, c) = redact_prefixed_api_tokens(&out);
        out = s;
        count += c;

        let (s, c) = redact_jwts(&out);
        out = s;
        count += c;

        let (s, c) = redact_bearer_tokens(&out);
        out = s;
        count += c;

        let (s, c) = redact_luhn_pans(&out);
        out = s;
        count += c;

        let (s, c) = redact_us_ssns(&out);
        out = s;
        count += c;

        let (s, c) = redact_ibans(&out);
        out = s;
        count += c;

        (out, count)
    }

    fn redact_bytes(&self, input: &[u8]) -> (Vec<u8>, usize) {
        if let Ok(text) = std::str::from_utf8(input) {
            let (redacted, count) = self.redact(text);
            return (redacted.into_bytes(), count);
        }
        let mut buf = input.to_vec();
        let mut count = 0usize;
        for needle in self.known_secret_needles() {
            let (next, hits) =
                replace_byte_slice(&buf, needle.as_bytes(), b"[REDACTED:VAULT-SECRET]");
            buf = next;
            count += hits;
        }
        let (final_buf, run_hits) = redact_binary_ascii_runs(&buf, |run| self.redact(run));
        (final_buf, count + run_hits)
    }
}

/// Scrub secrets and PII (plus optional known vault secrets in raw, URL-encoded, and Base64 forms)
/// from any exported report text.
#[must_use]
pub fn redact_export_text(input: &str, known_secrets: &[String]) -> (String, usize) {
    let gate = ExportRedactionGate::with_known_secrets(known_secrets.iter().cloned());
    gate.redact(input)
}

/// Scrub all structured text fields of enriched findings prior to format serialization
/// so format-specific escaping (HTML/JSON/CSV) can never conceal a secret or PII value.
#[must_use]
pub fn redact_enriched_findings<R: ExportRedactor + ?Sized>(
    items: &[EnrichedFinding],
    redactor: &R,
) -> (Vec<EnrichedFinding>, usize) {
    let mut total = 0usize;
    let out = items
        .iter()
        .map(|item| {
            let mut cloned = item.clone();
            let mut scrub = |field: &mut String| {
                let (next, c) = redactor.redact(field);
                *field = next;
                total += c;
            };
            scrub(&mut cloned.finding.title);
            scrub(&mut cloned.finding.summary);
            if let Some(asset) = cloned.finding.asset_id.as_mut() {
                scrub(asset);
            }
            if let Some(poc) = cloned.finding.poc_script.as_mut() {
                scrub(poc);
            }
            if let Some(triage) = cloned.triage.as_mut() {
                scrub(&mut triage.verification_note);
            }
            for ev in &mut cloned.evidence {
                scrub(&mut ev.note);
            }
            for rt in &mut cloned.retests {
                scrub(&mut rt.summary);
            }
            cloned
        })
        .collect();
    (out, total)
}

fn percent_encode_all_reserved(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if uppercase {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

fn replace_byte_slice(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> (Vec<u8>, usize) {
    if needle.is_empty() || haystack.len() < needle.len() {
        return (haystack.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    let mut count = 0usize;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
            count += 1;
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    (out, count)
}

fn redact_binary_ascii_runs<F>(input: &[u8], mut f: F) -> (Vec<u8>, usize)
where
    F: FnMut(&str) -> (String, usize),
{
    let mut out = Vec::with_capacity(input.len());
    let mut total = 0usize;
    let mut i = 0;
    while i < input.len() {
        if is_printable_or_ws(input[i]) {
            let start = i;
            while i < input.len() && is_printable_or_ws(input[i]) {
                i += 1;
            }
            if i - start >= 4
                && let Ok(run) = std::str::from_utf8(&input[start..i])
            {
                let (redacted, c) = f(run);
                out.extend_from_slice(redacted.as_bytes());
                total += c;
            } else {
                out.extend_from_slice(&input[start..i]);
            }
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    (out, total)
}

fn is_printable_or_ws(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\r' | b'\n')
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_placeholder_token(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    low.contains("example")
        || low.contains("placeholder")
        || low.contains("your_api_key")
        || low.contains("changeme")
        || low.contains("redacted")
        || low.contains("{{vault:")
}

fn redact_pem_private_keys(input: &str) -> (String, usize) {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";
    const PRIV_SUFFIX: &str = "PRIVATE KEY-----";

    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut pos = 0;
    while let Some(rel) = input[pos..].find(BEGIN) {
        let start = pos + rel;
        let after_begin = &input[start + BEGIN.len()..];
        let Some(hdr_end_rel) = after_begin.find(PRIV_SUFFIX) else {
            out.push_str(&input[pos..start + BEGIN.len()]);
            pos = start + BEGIN.len();
            continue;
        };
        let label = &after_begin[..hdr_end_rel];
        if label.len() > 32
            || !label
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
        {
            out.push_str(&input[pos..start + BEGIN.len()]);
            pos = start + BEGIN.len();
            continue;
        }
        let header_end = start + BEGIN.len() + hdr_end_rel + PRIV_SUFFIX.len();
        let mut search_limit = (header_end + 16_384).min(input.len());
        while search_limit > header_end && !input.is_char_boundary(search_limit) {
            search_limit -= 1;
        }
        let tail = &input[header_end..search_limit];
        let block_end = if let Some(end_rel) = tail.find(END) {
            let after_end = &tail[end_rel + END.len()..];
            if let Some(foot_rel) = after_end.find(PRIV_SUFFIX) {
                header_end + end_rel + END.len() + foot_rel + PRIV_SUFFIX.len()
            } else {
                header_end
            }
        } else {
            header_end
        };
        out.push_str(&input[pos..start]);
        out.push_str("[REDACTED:SEC-PRIVATE-KEY]");
        count += 1;
        pos = block_end;
    }
    out.push_str(&input[pos..]);
    (out, count)
}

fn redact_aws_keys(input: &str) -> (String, usize) {
    const PREFIXES: &[&[u8]] = &[
        b"AKIA", b"ASIA", b"AGPA", b"AIDA", b"AROA", b"AIPA", b"ANPA", b"ANVA",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        if i + 20 <= bytes.len()
            && (i == 0 || !is_word_byte(bytes[i - 1]))
            && PREFIXES.iter().any(|p| &bytes[i..i + 4] == *p)
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && (i + 20 == bytes.len() || !is_word_byte(bytes[i + 20]))
        {
            let candidate = &input[i..i + 20];
            if !is_placeholder_token(candidate) {
                out.push_str("[REDACTED:SEC-AWS-ACCESS-KEY]");
                count += 1;
                i += 20;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn redact_github_tokens(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        if boundary {
            if i + 40 <= bytes.len()
                && matches!(
                    &bytes[i..i + 4],
                    b"ghp_" | b"gho_" | b"ghs_" | b"ghu_" | b"ghr_"
                )
                && bytes[i + 4..i + 40].iter().all(u8::is_ascii_alphanumeric)
                && (i + 40 == bytes.len() || !is_word_byte(bytes[i + 40]))
            {
                let cand = &input[i..i + 40];
                if !is_placeholder_token(cand) {
                    out.push_str("[REDACTED:SEC-GITHUB-PAT]");
                    count += 1;
                    i += 40;
                    continue;
                }
            }
            if bytes[i..].starts_with(b"github_pat_") {
                let mut end = i + 11;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let body_len = end - (i + 11);
                if (22..=90).contains(&body_len)
                    && (end == bytes.len() || !is_word_byte(bytes[end]))
                {
                    let cand = &input[i..end];
                    if !is_placeholder_token(cand) {
                        out.push_str("[REDACTED:SEC-GITHUB-PAT]");
                        count += 1;
                        i = end;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn redact_prefixed_api_tokens(input: &str) -> (String, usize) {
    struct PrefixRule {
        prefix: &'static [u8],
        min_tail: usize,
        max_tail: usize,
        allow_dash: bool,
        allow_underscore: bool,
        tag: &'static str,
    }
    const RULES: &[PrefixRule] = &[
        PrefixRule {
            prefix: b"glpat-",
            min_tail: 20,
            max_tail: 40,
            allow_dash: true,
            allow_underscore: true,
            tag: "[REDACTED:SEC-GITLAB-PAT]",
        },
        PrefixRule {
            prefix: b"sk_live_",
            min_tail: 20,
            max_tail: 99,
            allow_dash: false,
            allow_underscore: false,
            tag: "[REDACTED:SEC-STRIPE-LIVE]",
        },
        PrefixRule {
            prefix: b"rk_live_",
            min_tail: 20,
            max_tail: 99,
            allow_dash: false,
            allow_underscore: false,
            tag: "[REDACTED:SEC-STRIPE-LIVE]",
        },
        PrefixRule {
            prefix: b"AIza",
            min_tail: 35,
            max_tail: 35,
            allow_dash: true,
            allow_underscore: true,
            tag: "[REDACTED:SEC-GCP-API-KEY]",
        },
        PrefixRule {
            prefix: b"xoxb-",
            min_tail: 10,
            max_tail: 80,
            allow_dash: true,
            allow_underscore: false,
            tag: "[REDACTED:SEC-SLACK-TOKEN]",
        },
        PrefixRule {
            prefix: b"xoxp-",
            min_tail: 10,
            max_tail: 80,
            allow_dash: true,
            allow_underscore: false,
            tag: "[REDACTED:SEC-SLACK-TOKEN]",
        },
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        let mut matched = false;
        if boundary {
            for rule in RULES {
                if bytes[i..].starts_with(rule.prefix) {
                    let mut end = i + rule.prefix.len();
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric()
                            || (rule.allow_dash && bytes[end] == b'-')
                            || (rule.allow_underscore && bytes[end] == b'_'))
                    {
                        end += 1;
                    }
                    let tail_len = end - (i + rule.prefix.len());
                    if tail_len >= rule.min_tail
                        && tail_len <= rule.max_tail
                        && (end == bytes.len() || !is_word_byte(bytes[end]))
                    {
                        let cand = &input[i..end];
                        if !is_placeholder_token(cand) {
                            out.push_str(rule.tag);
                            count += 1;
                            i = end;
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if matched {
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn redact_jwts(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !is_b64url_byte(bytes[i - 1]);
        if boundary && bytes[i..].starts_with(b"eyJ") {
            let mut p1 = i;
            while p1 < bytes.len() && is_b64url_byte(bytes[p1]) {
                p1 += 1;
            }
            if p1 - i >= 6
                && p1 < bytes.len()
                && bytes[p1] == b'.'
                && bytes[p1 + 1..].starts_with(b"eyJ")
            {
                let mut p2 = p1 + 1;
                while p2 < bytes.len() && is_b64url_byte(bytes[p2]) {
                    p2 += 1;
                }
                if p2 - (p1 + 1) >= 6 && p2 < bytes.len() && bytes[p2] == b'.' {
                    let mut p3 = p2 + 1;
                    while p3 < bytes.len() && is_b64url_byte(bytes[p3]) {
                        p3 += 1;
                    }
                    if p3 - (p2 + 1) >= 8 {
                        out.push_str("[REDACTED:SEC-JWT-TOKEN]");
                        count += 1;
                        i = p3;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn is_bearer_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
}

fn redact_bearer_tokens(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary
            && i + 7 <= bytes.len()
            && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && matches!(bytes[i + 6], b' ' | b'\t')
        {
            let mut tok_start = i + 7;
            while tok_start < bytes.len() && matches!(bytes[tok_start], b' ' | b'\t') {
                tok_start += 1;
            }
            if bytes[tok_start..].starts_with(b"[REDACTED:")
                || bytes[tok_start..].starts_with(b"{{vault:")
            {
                out.push_str(&input[i..tok_start]);
                i = tok_start;
                continue;
            }
            let mut tok_end = tok_start;
            while tok_end < bytes.len() && is_bearer_token_byte(bytes[tok_end]) {
                tok_end += 1;
            }
            if tok_end - tok_start >= 8 {
                out.push_str(&input[i..tok_start]);
                out.push_str("[REDACTED:SEC-BEARER-TOKEN]");
                count += 1;
                i = tok_end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn redact_luhn_pans(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let boundary_before =
            i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-');
        if boundary_before && matches!(bytes[i], b'3' | b'4' | b'5' | b'6' | b'2') {
            let mut end = i;
            let mut digits = String::with_capacity(19);
            let mut prev_sep = false;
            while end < bytes.len() && digits.len() < 20 {
                let b = bytes[end];
                if b.is_ascii_digit() {
                    digits.push(char::from(b));
                    prev_sep = false;
                    end += 1;
                } else if matches!(b, b' ' | b'-') && !prev_sep && !digits.is_empty() {
                    prev_sep = true;
                    end += 1;
                } else {
                    break;
                }
            }
            if prev_sep {
                end -= 1;
            }
            let boundary_after =
                end == bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'-');
            if boundary_after && is_known_card_prefix(&digits) && luhn_valid(&digits) {
                out.push_str("[REDACTED:PII-PAYMENT-CARD]");
                count += 1;
                i = end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn is_known_card_prefix(digits: &str) -> bool {
    let len = digits.len();
    if digits.starts_with('4') && matches!(len, 13 | 16 | 19) {
        return true;
    }
    if (digits.starts_with("34") || digits.starts_with("37")) && len == 15 {
        return true;
    }
    if len == 16 {
        if let Ok(p2) = digits[..2].parse::<u32>()
            && (51..=55).contains(&p2)
        {
            return true;
        }
        if let Ok(p4) = digits[..4].parse::<u32>()
            && ((2221..=2720).contains(&p4) || p4 == 6011)
        {
            return true;
        }
        if digits.starts_with("65") {
            return true;
        }
    }
    false
}

fn luhn_valid(digits: &str) -> bool {
    if digits.len() < 13 || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn redact_us_ssns(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let before_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-');
        if before_ok
            && i + 11 <= bytes.len()
            && bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3] == b'-'
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6] == b'-'
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit()
            && bytes[i + 10].is_ascii_digit()
            && (i + 11 == bytes.len()
                || (!bytes[i + 11].is_ascii_alphanumeric() && bytes[i + 11] != b'-'))
        {
            let cand = &input[i..i + 11];
            let area = &cand[0..3];
            let group = &cand[4..6];
            let serial = &cand[7..11];
            let area_num = area.parse::<u16>().unwrap_or(0);
            if area_num != 0
                && area_num != 666
                && area_num < 900
                && group != "00"
                && serial != "0000"
            {
                out.push_str("[REDACTED:PII-US-SSN]");
                count += 1;
                i += 11;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn redact_ibans(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if before_ok
            && i + 15 <= bytes.len()
            && bytes[i].is_ascii_uppercase()
            && bytes[i + 1].is_ascii_uppercase()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
        {
            let mut end = i + 4;
            let mut compact = String::with_capacity(34);
            compact.push_str(&input[i..i + 4]);
            let mut prev_space = false;
            while end < bytes.len() && compact.len() < 34 {
                let b = bytes[end];
                if b.is_ascii_uppercase() || b.is_ascii_digit() {
                    compact.push(char::from(b));
                    prev_space = false;
                    end += 1;
                } else if b == b' ' && !prev_space {
                    if end + 1 < bytes.len()
                        && (bytes[end + 1].is_ascii_uppercase() || bytes[end + 1].is_ascii_digit())
                    {
                        prev_space = true;
                        end += 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if prev_space {
                end -= 1;
            }
            let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if after_ok && iban_mod97_valid(&compact) {
                out.push_str("[REDACTED:PII-IBAN]");
                count += 1;
                i = end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn iban_mod97_valid(iban: &str) -> bool {
    if iban.len() < 15 || iban.len() > 34 || !iban.is_ascii() {
        return false;
    }
    let bytes = iban.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    let rearranged = format!("{}{}", &iban[4..], &iban[..4]);
    let mut rem: u32 = 0;
    for b in rearranged.bytes() {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else if b.is_ascii_uppercase() {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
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
            retests: Vec::new(),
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
    fn deduplication_upgrades_poe_triage_notes_and_uses_canonical_fallback_across_all_exporters()
    -> Result<(), Box<dyn std::error::Error>> {
        let nuclei_candidate = EnrichedFinding {
            finding: FindingRecord {
                id: "nuclei-sqli-1".to_string(),
                title: "Generic SQLi".to_string(),
                severity: "medium".to_string(),
                vuln_class: "sql-injection".to_string(),
                status: "candidate".to_string(),
                asset_id: Some("http://shop.lab.local:80/api/orders/101?b=2&a=1".to_string()),
                traffic_id: Some(10),
                summary: "Detected by Nuclei template".to_string(),
                poc_script: None,
                created_at_ms: 1000,
            },
            triage: Some(FindingTriageRecord {
                finding_id: "nuclei-sqli-1".to_string(),
                fingerprint: String::new(),
                poe_level: "L1".to_string(),
                triage_status: "pending".to_string(),
                verification_note: "Nuclei passive match".to_string(),
                updated_at_ms: 1000,
            }),
            evidence: vec![FindingEvidenceRecord {
                id: 1,
                finding_id: "nuclei-sqli-1".to_string(),
                traffic_id: 10,
                poe_level: "L1".to_string(),
                note: "Template hit".to_string(),
                created_at_ms: 1000,
            }],
            cvss4: None,
            retests: Vec::new(),
        };

        let penta_verified = EnrichedFinding {
            finding: FindingRecord {
                id: "penta-sqli-1".to_string(),
                title: "SQL Injection on Orders API".to_string(),
                severity: "critical".to_string(),
                vuln_class: "CWE-89".to_string(),
                status: "verified".to_string(),
                asset_id: Some(
                    "https://shop.lab.local:443/api//orders/999/?a=9&b=0#sec".to_string(),
                ),
                traffic_id: Some(11),
                summary: "Verified SQLi".to_string(),
                poc_script: Some("curl -s https://shop.lab.local/api/orders/999".to_string()),
                created_at_ms: 1005,
            },
            triage: Some(FindingTriageRecord {
                finding_id: "penta-sqli-1".to_string(),
                fingerprint: String::new(),
                poe_level: "L3".to_string(),
                triage_status: "confirmed".to_string(),
                verification_note: "Verified by PoC replay".to_string(),
                updated_at_ms: 1005,
            }),
            evidence: vec![FindingEvidenceRecord {
                id: 2,
                finding_id: "penta-sqli-1".to_string(),
                traffic_id: 11,
                poe_level: "L3".to_string(),
                note: "Boolean differential 200 vs 500".to_string(),
                created_at_ms: 1005,
            }],
            cvss4: None,
            retests: vec![FindingRetestRecord {
                id: 42,
                finding_id: "penta-sqli-1".to_string(),
                timestamp_ms: 2000,
                verdict: "fixed".to_string(),
                status_code: Some(400),
                summary: "Parameterized query deployed".to_string(),
                evidence_blob_hash: None,
            }],
        };

        let pair = [nuclei_candidate, penta_verified];
        let deduped = deduplicate_enriched_findings(&pair);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].finding.severity, "critical");
        assert_eq!(deduped[0].finding.status, "verified");
        let triage = deduped[0].triage.as_ref().ok_or("missing merged triage")?;
        assert_eq!(triage.poe_level, "L3");
        assert_eq!(triage.triage_status, "confirmed");
        assert!(triage.verification_note.contains("Nuclei passive match"));
        assert!(triage.verification_note.contains("Verified by PoC replay"));
        assert_eq!(deduped[0].evidence.len(), 2);
        assert_eq!(deduped[0].retests.len(), 1);

        let md = export_findings_markdown(&pair);
        assert!(md.contains("Total findings: **1**"));
        assert!(md.contains("parameterized prepared statements"));
        assert!(md.contains("Retest History"));
        assert!(md.contains("Parameterized query deployed"));

        let html = export_executive_report_html("lab", &pair, &[], &[]);
        assert!(html.contains("Active Findings: 1"));
        assert!(html.contains("parameterized prepared statements"));
        assert!(html.contains("Retest History"));
        assert!(html.contains("Parameterized query deployed"));

        let sarif = export_findings_sarif_value(&pair);
        assert_eq!(
            sarif["runs"][0]["results"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            sarif["runs"][0]["results"][0]["properties"]["retest_count"],
            1
        );

        let csv = export_findings_csv(&pair);
        assert_eq!(csv.lines().count(), 2);

        let json_val: Value = serde_json::from_str(&export_findings_json(&pair))?;
        assert_eq!(json_val["count"], 1);
        assert_eq!(
            json_val["findings"][0]["retests"].as_array().map(Vec::len),
            Some(1)
        );
        Ok(())
    }

    #[test]
    fn universal_redaction_gate_scrubs_vault_variants_secrets_and_pii_across_all_formats() {
        let vault_secret = "vlt_s3cr3t/tok+en=9988";
        let url_upper = percent_encode_all_reserved(vault_secret, true);
        let url_lower = percent_encode_all_reserved(vault_secret, false);
        let b64_std = STANDARD.encode(vault_secret.as_bytes());
        let b64_nopad = STANDARD_NO_PAD.encode(vault_secret.as_bytes());
        let b64_url = URL_SAFE_NO_PAD.encode(vault_secret.as_bytes());
        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let gh_tok = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );
        let bearer_val = "live_bearer_secret_987654321";
        let pem = format!(
            "-----BEGIN RSA {}-----\nMIIEpAIBAAKCAQEA1234567890\n-----END RSA {}-----",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let pan = format!("4111{}", "111111111111");
        let ssn = format!("{}-{}-{}", "123", "45", "6789");
        let iban = format!("DE89{}", "370400440532013000");

        let payload = format!(
            "raw={vault_secret} urlU={url_upper} urlL={url_lower} b64={b64_std} b64np={b64_nopad} b64u={b64_url} aws={aws_key} gh={gh_tok} jwt={jwt} Authorization: Bearer {bearer_val} pem={pem} pan={pan} ssn={ssn} iban={iban}"
        );

        let enriched = vec![EnrichedFinding {
            finding: FindingRecord {
                id: "F-LEAK".to_string(),
                title: format!("Exposed token {aws_key}"),
                severity: "critical".to_string(),
                vuln_class: "CWE-798".to_string(),
                status: "verified".to_string(),
                asset_id: Some("https://api.lab.local/debug".to_string()),
                traffic_id: Some(1),
                summary: payload.clone(),
                poc_script: Some(format!(
                    "curl -H 'Authorization: Bearer {bearer_val}' https://api.lab.local/debug"
                )),
                created_at_ms: 1000,
            },
            triage: Some(FindingTriageRecord {
                finding_id: "F-LEAK".to_string(),
                fingerprint: "fp-leak".to_string(),
                poe_level: "L3".to_string(),
                triage_status: "confirmed".to_string(),
                verification_note: format!("Saw {ssn} and {iban}"),
                updated_at_ms: 1000,
            }),
            evidence: Vec::new(),
            cvss4: None,
            retests: vec![FindingRetestRecord {
                id: 1,
                finding_id: "F-LEAK".to_string(),
                timestamp_ms: 1001,
                verdict: "reproduced".to_string(),
                status_code: Some(200),
                summary: format!("Still leaking {pan} and {b64_std}"),
                evidence_blob_hash: None,
            }],
        }];

        let gate = ExportRedactionGate::with_known_secrets([vault_secret.to_string()]);
        assert!(!format!("{gate:?}").contains(vault_secret));

        let (scrubbed_items, pre_count) = redact_enriched_findings(&enriched, &gate);
        assert!(pre_count >= 12);

        let formats = [
            ("md", export_findings_markdown(&scrubbed_items)),
            ("sarif", export_findings_sarif(&scrubbed_items)),
            (
                "html",
                export_executive_report_html("lab", &scrubbed_items, &[], &[]),
            ),
            ("csv", export_findings_csv(&scrubbed_items)),
            ("json", export_findings_json(&scrubbed_items)),
        ];
        let forbidden = [
            vault_secret,
            url_upper.as_str(),
            url_lower.as_str(),
            b64_std.as_str(),
            b64_nopad.as_str(),
            b64_url.as_str(),
            aws_key.as_str(),
            gh_tok.as_str(),
            jwt.as_str(),
            bearer_val,
            "MIIEpAIBAAKCAQEA1234567890",
            pan.as_str(),
            ssn.as_str(),
            iban.as_str(),
        ];

        for (fmt_name, rendered) in &formats {
            let (final_out, _) = gate.redact(rendered);
            for secret in &forbidden {
                assert!(
                    !final_out.contains(secret),
                    "secret '{secret}' leaked into {fmt_name} export"
                );
            }
            let (second, second_count) = gate.redact(&final_out);
            assert_eq!(second, final_out, "{fmt_name} redaction not idempotent");
            assert_eq!(second_count, 0, "{fmt_name} second pass mutated text");
        }

        let (direct, direct_count) = redact_export_text(&payload, &[vault_secret.to_string()]);
        assert!(direct_count >= 10);
        for secret in &forbidden {
            assert!(!direct.contains(secret), "direct helper leaked '{secret}'");
        }
    }

    #[test]
    fn redact_pem_handles_multibyte_utf8_straddling_16kb_window_boundary() {
        // Place multi-byte em-dashes (`—`, 3 bytes each) directly across `header_end + 16_384`
        let header = format!("-----BEGIN RSA {}-----\n", "PRIVATE KEY");
        let padding_1 = "a".repeat(16_383);
        let payload_straddling = format!("{header}{padding_1}——— trailing text without end");
        let (redacted_1, count_1) = redact_export_text(&payload_straddling, &[]);
        assert_eq!(count_1, 1);
        assert!(redacted_1.contains("[REDACTED:SEC-PRIVATE-KEY]"));
        assert!(redacted_1.contains("trailing text without end"));

        // Also test 4-byte emoji straddling every possible offset mod 4 around 16_384
        for offset in 16_380..=16_385 {
            let pad = "x".repeat(offset);
            let sample = format!("{header}{pad}🔥🔥🔥 tail");
            let (out, count) = redact_export_text(&sample, &[]);
            assert_eq!(count, 1);
            assert!(out.contains("[REDACTED:SEC-PRIVATE-KEY]"));
        }

        // Also verify `deduplicate_enriched_findings` with `asset_id: None` and em-dash title
        let finding_emdash = EnrichedFinding {
            finding: FindingRecord {
                id: "F-UTF8".to_string(),
                title: "IDOR — Invoice API".to_string(),
                severity: "high".to_string(),
                vuln_class: "CWE-639".to_string(),
                status: "verified".to_string(),
                asset_id: None,
                traffic_id: None,
                summary: "Summary — with em-dash and 🔥".to_string(),
                poc_script: None,
                created_at_ms: 1000,
            },
            triage: None,
            evidence: Vec::new(),
            cvss4: None,
            retests: Vec::new(),
        };
        let deduped = deduplicate_enriched_findings(&[finding_emdash.clone(), finding_emdash]);
        assert_eq!(deduped.len(), 1);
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
            retests: Vec::new(),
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

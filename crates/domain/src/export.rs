//! Multi-format Finding exporters (`CSV`, `JSON`, `Markdown`, `SARIF 2.1.0`, `HTML`, `PDF`, and
//! the attestation report)
//! with FIRST CVSS v4.0 vector parsing/scoring, PoE levels, triage status,
//! fingerprints, Living Remediation guidance, retest history, bound traffic evidence,
//! and the universal Export Redaction Gate.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::re::BinaryPlace;

mod attestation;
mod linked;
pub(crate) mod markdown;
mod pdf;
mod report;
mod untried;

pub use attestation::{AttestationInput, export_attestation_markdown};
pub use linked::{LinkedReport, ReportFormat, is_screenshot_asset};
pub(crate) use pdf::utc_minute;
pub use pdf::{PdfBlock, PdfError, PdfReport, export_findings_pdf, render_pdf};
pub use report::{
    Exported, ReportError, Screenshots, export_workspace_attestation, export_workspace_pdf,
};

use crate::fingerprint::{
    compute_finding_fingerprint, exported_fingerprint, names_a_place, normalize_vuln_class,
};
use crate::screenshot::Screenshot;
use crate::store::{
    CoverageEntryRecord, FindingCvss4Record, FindingEvidenceRecord, FindingLane, FindingRecord,
    FindingRetestRecord, FindingTriageRecord, PassiveAlertRecord, finding_verdict_label,
    given_by_words, triage_label,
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

/// Who a report says gave a finding's verdict.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictAuthor {
    Person,
    #[default]
    Machine,
}

impl VerdictAuthor {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Machine => "machine",
        }
    }

    /// As the reports for people say it.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Person => "given by a person",
            Self::Machine => "given by Penta",
        }
    }
}

/// What a report says of a finding's verdict. One made without a store was given by a machine
/// and has no mark.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportVerdict {
    #[serde(default)]
    pub lane: FindingLane,
    #[serde(default, rename = "verdict_by")]
    pub by: VerdictAuthor,
    /// A newer result disagrees with the person's verdict, and nobody has answered it.
    #[serde(default)]
    pub new_result_disagrees: bool,
    /// A person decided it: it is never merged with another finding.
    #[serde(skip)]
    pub judged: bool,
    /// The retests, by id, whose result was not applied to the finding.
    #[serde(skip)]
    pub not_applied: Vec<i64>,
}

/// The words for an open mark, the same in every report for people.
const DISAGREES: &str = "A newer result disagrees";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedFinding {
    pub finding: FindingRecord,
    pub triage: Option<FindingTriageRecord>,
    pub evidence: Vec<FindingEvidenceRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss4: Option<CvssV4Score>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retests: Vec<FindingRetestRecord>,
    /// Sanitized screenshots, which only the HTML, Markdown and PDF reports carry.
    #[serde(skip)]
    pub screenshots: Vec<Screenshot>,
    #[serde(flatten)]
    pub verdict: ReportVerdict,
}

impl EnrichedFinding {
    /// The verdict in one word, as the screen has it.
    #[must_use]
    pub fn verdict_label(&self) -> &'static str {
        let triage = self
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        finding_verdict_label(&self.finding.status, triage, self.verdict.lane)
    }

    /// What a list of retests adds to one whose result was not applied.
    fn kept_words(&self, retest: &FindingRetestRecord) -> &'static str {
        if self.verdict.not_applied.contains(&retest.id) {
            ", not applied"
        } else {
            ""
        }
    }

    /// The retests as the machine formats list them; `outcome` is set on one not applied.
    fn listed_retests(&self) -> Value {
        let mut listed = json!(self.retests);
        if let Some(rows) = listed.as_array_mut() {
            for (row, retest) in rows.iter_mut().zip(&self.retests) {
                if self.verdict.not_applied.contains(&retest.id) {
                    row["outcome"] = json!("not applied");
                }
            }
        }
        listed
    }

    /// The verdict and who gave it.
    fn verdict_words(&self) -> String {
        format!("{}, {}", self.verdict_label(), self.verdict.by.words())
    }

    /// The label as a machine reads it: `not_exploitable`, `wont_fix`.
    fn verdict_code(&self) -> String {
        self.verdict_label()
            .replace('\'', "")
            .replace(' ', "_")
            .to_ascii_lowercase()
    }

    /// Whether a report may say how fresh the proof is: what a person said was exploited or
    /// confirmed is never called unverified.
    fn says_staleness(&self, staleness: &FindingStaleness) -> bool {
        staleness.status != StalenessStatus::Unverified
            || self.verdict.by != VerdictAuthor::Person
            || !matches!(self.verdict_label(), "Exploited" | "Confirmed")
    }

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

    /// Compute the staleness classification for this enriched finding using its attached retest
    /// history (including any retests merged by cross-tool deduplication). A retest that was not
    /// applied says nothing of how fresh the finding is.
    #[must_use]
    pub fn staleness(&self, now_ms: i64, stale_after_days: u64) -> FindingStaleness {
        compute_finding_staleness_inner(
            &self.finding,
            self.retests
                .iter()
                .filter(|rt| !self.verdict.not_applied.contains(&rt.id)),
            false,
            now_ms,
            stale_after_days,
        )
    }
}

/// Default threshold (in days) after which a verified finding is considered [`StalenessStatus::Stale`].
pub const DEFAULT_STALE_AFTER_DAYS: u64 = 30;

const MS_PER_DAY: i128 = 86_400_000;

/// Freshness / staleness classification for a security finding relative to its latest verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StalenessStatus {
    Fresh,
    Aging,
    Stale,
    Unverified,
}

impl StalenessStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Aging => "aging",
            Self::Stale => "stale",
            Self::Unverified => "unverified",
        }
    }

    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Fresh => "Fresh",
            Self::Aging => "Aging",
            Self::Stale => "Stale",
            Self::Unverified => "Unverified",
        }
    }
}

impl fmt::Display for StalenessStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic staleness metadata computed for a finding against a reference timestamp (`now_ms`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingStaleness {
    pub status: StalenessStatus,
    pub age_days: Option<u64>,
    pub last_verified_at_ms: Option<i64>,
    pub stale_after_days: u64,
}

/// Compute finding staleness from persisted retest history and finding verification state.
///
/// Uses the newest retest matching `finding.id` with a `verified` or `still_vulnerable` verdict; if none
/// exist and the finding itself has status `verified`, falls back to `finding.created_at_ms`.
/// Otherwise returns [`StalenessStatus::Unverified`].
///
/// Classification thresholds:
/// - `age_days <= stale_after_days / 2` -> [`StalenessStatus::Fresh`]
/// - `age_days <= stale_after_days` -> [`StalenessStatus::Aging`]
/// - `age_days > stale_after_days` -> [`StalenessStatus::Stale`]
#[must_use]
pub fn compute_finding_staleness(
    finding: &FindingRecord,
    retests: &[FindingRetestRecord],
    now_ms: i64,
    stale_after_days: u64,
) -> FindingStaleness {
    compute_finding_staleness_inner(finding, retests.iter(), true, now_ms, stale_after_days)
}

fn compute_finding_staleness_inner<'a>(
    finding: &FindingRecord,
    retests: impl Iterator<Item = &'a FindingRetestRecord>,
    filter_by_finding_id: bool,
    now_ms: i64,
    stale_after_days: u64,
) -> FindingStaleness {
    let newest_verified_retest_ms = retests
        .filter(|rt| !filter_by_finding_id || rt.finding_id == finding.id)
        .filter(|rt| is_verified_retest_verdict(&rt.verdict))
        .map(|rt| rt.timestamp_ms)
        .max();

    let last_verified_at_ms = newest_verified_retest_ms.or_else(|| {
        if is_verified_finding_status(&finding.status) {
            Some(finding.created_at_ms)
        } else {
            None
        }
    });

    let Some(verified_ts) = last_verified_at_ms else {
        return FindingStaleness {
            status: StalenessStatus::Unverified,
            age_days: None,
            last_verified_at_ms: None,
            stale_after_days,
        };
    };

    let elapsed_ms = (i128::from(now_ms) - i128::from(verified_ts)).max(0);
    let age_days = u64::try_from(elapsed_ms / MS_PER_DAY).unwrap_or(u64::MAX);
    let status = if age_days <= stale_after_days / 2 {
        StalenessStatus::Fresh
    } else if age_days <= stale_after_days {
        StalenessStatus::Aging
    } else {
        StalenessStatus::Stale
    };

    FindingStaleness {
        status,
        age_days: Some(age_days),
        last_verified_at_ms: Some(verified_ts),
        stale_after_days,
    }
}

fn is_verified_retest_verdict(verdict: &str) -> bool {
    matches!(
        verdict.trim().to_ascii_lowercase().as_str(),
        "verified" | "still_vulnerable"
    )
}

fn is_verified_finding_status(status: &str) -> bool {
    matches!(status.trim().to_ascii_lowercase().as_str(), "verified")
}

fn current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Merge raw findings with their triage metadata, bound traffic evidence links, and the CVSS v4.0
/// score computed from each finding's stored base metrics. A finding without stored metrics has
/// no CVSS score.
#[must_use]
pub fn enrich_findings(
    findings: &[FindingRecord],
    triages: &[FindingTriageRecord],
    evidence: &[FindingEvidenceRecord],
    cvss4_vectors: &[FindingCvss4Record],
) -> Vec<EnrichedFinding> {
    enrich_findings_with_retests(findings, triages, evidence, &[], cvss4_vectors)
}

/// Merge raw findings with triage metadata, bound traffic evidence links, retest history, and CVSS v4.0 scores.
#[must_use]
pub(crate) fn enrich_findings_with_retests(
    findings: &[FindingRecord],
    triages: &[FindingTriageRecord],
    evidence: &[FindingEvidenceRecord],
    retests: &[FindingRetestRecord],
    cvss4_vectors: &[FindingCvss4Record],
) -> Vec<EnrichedFinding> {
    let cvss_map: HashMap<&str, CvssV4Score> = cvss4_vectors
        .iter()
        .filter_map(|r| {
            validate_cvss4_vector(&r.vector)
                .ok()
                .map(|s| (r.finding_id.as_str(), s))
        })
        .collect();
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
            cvss4: cvss_map.get(f.id.as_str()).cloned(),
            retests: retest_map.remove(f.id.as_str()).unwrap_or_default(),
            screenshots: Vec::new(),
            verdict: ReportVerdict::default(),
        })
        .collect()
}

/// Export enriched findings as RFC 4180 CSV (automatically deduplicated).
#[must_use]
pub fn export_findings_csv(items: &[EnrichedFinding]) -> String {
    let deduped = deduplicate_enriched_findings(items);
    let mut out = String::from(
        "id,title,severity,vuln_class,status,triage_status,poe_level,asset_id,traffic_id,evidence_count,fingerprint,cvss4_score,cvss4_vector,summary,lane,verdict,verdict_by,new_result_disagrees\n",
    );
    for item in &deduped {
        let f = &item.finding;
        let triage_status = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let fp = exported_fingerprint(item.triage.as_ref().map_or("", |t| t.fingerprint.as_str()));
        let cvss = item.cvss4.as_ref();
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
            csv_escape(&fp),
            cvss.map_or_else(String::new, |c| format!("{:.1}", c.score)),
            csv_escape(cvss.map_or("", |c| c.vector.as_str())),
            csv_escape(&f.summary),
            item.verdict.lane.as_str().to_string(),
            item.verdict_code(),
            item.verdict.by.as_str().to_string(),
            item.verdict.new_result_disagrees.to_string(),
        ]
        .join(",");
        out.push_str(&row);
        out.push('\n');
    }
    out
}

#[derive(Serialize)]
struct JsonExportFinding {
    #[serde(flatten)]
    enriched: EnrichedFinding,
    verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    staleness: Option<FindingStaleness>,
}

/// Export enriched findings as structured pretty JSON (automatically deduplicated) with finding
/// staleness metadata evaluated at `now_ms` against `stale_after_days`.
#[must_use]
pub fn export_findings_json_with_staleness(
    items: &[EnrichedFinding],
    now_ms: i64,
    stale_after_days: u64,
) -> String {
    let deduped = deduplicate_enriched_findings(items);
    let enriched: Vec<JsonExportFinding> = deduped
        .into_iter()
        .map(|mut item| {
            if let Some(triage) = &mut item.triage {
                triage.fingerprint = exported_fingerprint(&triage.fingerprint);
            }
            let staleness = Some(item.staleness(now_ms, stale_after_days))
                .filter(|staleness| item.says_staleness(staleness));
            JsonExportFinding {
                verdict: item.verdict_code(),
                enriched: item,
                staleness,
            }
        })
        .collect();
    let mut report = json!({
        "schema": "penta.findings.v1",
        "count": enriched.len(),
        "findings": enriched,
    });
    if let Some(rows) = report["findings"].as_array_mut() {
        for (row, found) in rows.iter_mut().zip(&enriched) {
            row["retests"] = found.enriched.listed_retests();
        }
    }
    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
}

/// Export enriched findings as structured pretty JSON (automatically deduplicated).
#[must_use]
pub fn export_findings_json(items: &[EnrichedFinding]) -> String {
    export_findings_json_with_staleness(items, current_unix_ms(), DEFAULT_STALE_AFTER_DAYS)
}

/// Export enriched findings as a clean Markdown report (automatically deduplicated,
/// with Living Findings Library remediation, retest history, and staleness indicators evaluated at
/// `now_ms` against `stale_after_days`).
#[must_use]
pub fn export_findings_markdown_with_staleness(
    items: &[EnrichedFinding],
    now_ms: i64,
    stale_after_days: u64,
) -> String {
    let marked = markdown_marked(items, now_ms, stale_after_days);
    LinkedReport::new(ReportFormat::Markdown, marked, items).inline()
}

fn markdown_marked(items: &[EnrichedFinding], now_ms: i64, stale_after_days: u64) -> String {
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
        let staleness = item.staleness(now_ms, stale_after_days);
        let rem = lookup_living_remediation(&f.vuln_class);
        out.push_str(&format!(
            "## [{}] {} ({})\n\n",
            f.severity.to_ascii_uppercase(),
            markdown::line(&f.title),
            markdown::code(&f.vuln_class)
        ));
        out.push_str(&format!(
            "- **Lifecycle:** {} | **Status:** {} | **PoE Level:** {}\n",
            f.status,
            triage_label(triage),
            poe
        ));
        out.push_str(&format!("- **Verdict:** {}\n", item.verdict_words()));
        if item.verdict.new_result_disagrees {
            out.push_str(&format!("- **{DISAGREES}** with this verdict.\n"));
        }
        if let Some(days) = staleness.age_days {
            out.push_str(&format!(
                "- **Staleness:** {} ({days}d since last verification; stale after {}d)\n",
                staleness.status.label(),
                staleness.stale_after_days
            ));
        } else if item.says_staleness(&staleness) {
            out.push_str(&format!(
                "- **Staleness:** {} (never verified; stale after {}d)\n",
                staleness.status.label(),
                staleness.stale_after_days
            ));
        }
        if let Some(cvss) = &item.cvss4 {
            out.push_str(&format!(
                "- **CVSS v4.0:** {:.1} ({} · {}) — `{}`\n",
                cvss.score,
                cvss.nomenclature,
                cvss.severity.to_ascii_uppercase(),
                cvss.vector
            ));
        } else {
            out.push_str("- **CVSS v4.0:** not scored (no base metrics recorded)\n");
        }
        if let Some(asset) = &f.asset_id {
            out.push_str(&format!("- **Asset:** {}\n", markdown::code(asset)));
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
        out.push_str(&format!("\n{}\n\n", markdown::block(&f.summary)));
        if let Some(poc) = f
            .poc_script
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push_str("### Proof of Concept\n\n");
            markdown::fenced(&mut out, "bash", poc);
            out.push('\n');
        }
        item.screenshots
            .iter()
            .for_each(|shot| out.push_str(&linked::mark(shot)));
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
                    format!(" — {}", markdown::line(rt.summary.trim()))
                };
                let by =
                    given_by_words(&rt.given_by).map_or_else(String::new, |by| format!(", {by}"));
                out.push_str(&format!(
                    "- **{}**{}{}{} @ `{}`{}\n",
                    rt.verdict,
                    status_str,
                    by,
                    item.kept_words(rt),
                    rt.timestamp_ms,
                    summary_str
                ));
            }
            out.push('\n');
        }
    }
    out
}

/// Export enriched findings as a clean Markdown report (automatically deduplicated,
/// with Living Findings Library remediation and retest history).
#[must_use]
pub fn export_findings_markdown(items: &[EnrichedFinding]) -> String {
    export_findings_markdown_with_staleness(items, current_unix_ms(), DEFAULT_STALE_AFTER_DAYS)
}

/// [`export_findings_markdown`] with its screenshots still to be put in.
#[must_use]
pub fn export_findings_markdown_linked(items: &[EnrichedFinding]) -> LinkedReport {
    let marked = markdown_marked(items, current_unix_ms(), DEFAULT_STALE_AFTER_DAYS);
    LinkedReport::new(ReportFormat::Markdown, marked, items)
}

/// Build a strict OASIS SARIF 2.1.0 & GitHub Code Scanning-compatible JSON `Value` with explicit
/// staleness evaluation parameters (`now_ms`, `stale_after_days`), emitting
/// `result.properties.staleness` and `result.properties.stalenessAgeDays` alongside all SARIF
/// 2.1.0 taxonomies, rules, CVSS v4.0 scores, suppressions, and chronological `codeFlows`.
#[must_use]
pub fn export_findings_sarif_value_with_staleness(
    items: &[EnrichedFinding],
    now_ms: i64,
    stale_after_days: u64,
) -> Value {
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
        let cvss = item.cvss4.as_ref();
        let cvss_score = cvss.map_or(0.0, |c| c.score);
        let staleness = item.staleness(now_ms, stale_after_days);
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
            if let Some(cvss) = cvss
                && cvss.score > rule_max_scores[idx]
            {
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
            rule_max_scores.push(cvss_score);
            rule_max_levels.push(level);
            rules.push(build_sarif_rule(&rule_id, level, cvss, taxon_ref.as_ref()));
            idx
        };

        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let triage = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let in_binary = f.asset_id.as_deref().and_then(BinaryPlace::parse);
        let artifact_uri = normalize_sarif_artifact_uri(
            in_binary
                .as_ref()
                .map(|place| place.file.as_str())
                .or(f.asset_id.as_deref()),
        );
        let mut physical_location = json!({ "artifactLocation": { "uri": artifact_uri } });
        match &in_binary {
            // A binary has addresses, not lines.
            Some(place) => {
                physical_location["address"] = json!({ "absoluteAddress": place.address });
            }
            None => physical_location["region"] = json!({ "startLine": 1 }),
        }
        let primary_hash = compute_primary_location_line_hash(item, &rule_id, &artifact_uri);
        let rank = cvss.map(|c| ((c.score * 100.0).round() / 10.0).clamp(0.0, 100.0));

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
            obj.insert(
                "pentaFindingFingerprint".to_string(),
                json!(exported_fingerprint(fp)),
            );
        }

        let mut result_obj = json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": level,
            "message": { "text": format!("{}: {}", f.title, f.summary) },
            "locations": [{ "physicalLocation": physical_location }],
            "partialFingerprints": partial_fingerprints,
            "properties": {
                "finding_id": f.id,
                "status": f.status,
                "triage_status": triage,
                "lane": item.verdict.lane.as_str(),
                "verdict": item.verdict_code(),
                "verdict_by": item.verdict.by.as_str(),
                "new_result_disagrees": item.verdict.new_result_disagrees,
                "poe_level": poe,
                "evidence_count": item.evidence.len(),
                "retest_count": item.retests.len(),
                "retests": item.listed_retests(),
                "poc": f.poc_script,
            }
        });
        if item.says_staleness(&staleness)
            && let Some(props) = result_obj
                .get_mut("properties")
                .and_then(Value::as_object_mut)
        {
            props.insert("staleness".into(), json!(staleness.status.as_str()));
            props.insert("stalenessAgeDays".into(), json!(staleness.age_days));
            props.insert(
                "stalenessLastVerifiedAtMs".into(),
                json!(staleness.last_verified_at_ms),
            );
            props.insert(
                "stalenessThresholdDays".into(),
                json!(staleness.stale_after_days),
            );
        }

        if let Some(cvss) = cvss
            && let Some(props) = result_obj
                .get_mut("properties")
                .and_then(Value::as_object_mut)
        {
            props.insert(
                "security-severity".to_string(),
                json!(format!("{:.1}", cvss.score)),
            );
            props.insert("cvss4_score".to_string(), json!(cvss.score));
            props.insert("cvss4_vector".to_string(), json!(cvss.vector));
            props.insert("cvss4_nomenclature".to_string(), json!(cvss.nomenclature));
        }
        if let Some(rank) = rank
            && let Some(obj) = result_obj.as_object_mut()
        {
            obj.insert("rank".to_string(), json!(rank));
        }

        if let Some(obj) = result_obj.as_object_mut() {
            if let Some(tref) = taxon_ref {
                obj.insert("taxa".to_string(), json!([tref]));
            }
            if let Some(suppressions) = sarif_suppression_for_triage(item.triage.as_ref()) {
                obj.insert("suppressions".to_string(), suppressions);
            }
            if let Some(code_flows) = build_sarif_code_flows(item, &physical_location) {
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

/// Build a strict OASIS SARIF 2.1.0 & GitHub Code Scanning-compatible JSON `Value`, populating
/// `taxonomies` (MITRE CWE 4.16), `automationDetails`, `invocations`, `tool.driver.semanticVersion`,
/// deduplicated `tool.driver.rules` (with CWE `relationships`, max `security-severity`, and
/// `LivingRemediation` help text), `ruleIndex`, `taxa`, `rank` (`0.0..=100.0`), `suppressions`,
/// RFC 3986 relative `artifactLocation.uri`, chronological `codeFlows`, CVSS v4.0 properties,
/// retest history, staleness properties, and `partialFingerprints.primaryLocationLineHash`.
#[must_use]
pub fn export_findings_sarif_value(items: &[EnrichedFinding]) -> Value {
    export_findings_sarif_value_with_staleness(items, current_unix_ms(), DEFAULT_STALE_AFTER_DAYS)
}

/// Export enriched findings as a strict GitHub-compatible SARIF 2.1.0 JSON string with explicit
/// staleness evaluation parameters (`now_ms`, `stale_after_days`).
#[must_use]
pub fn export_findings_sarif_with_staleness(
    items: &[EnrichedFinding],
    now_ms: i64,
    stale_after_days: u64,
) -> String {
    serde_json::to_string_pretty(&export_findings_sarif_value_with_staleness(
        items,
        now_ms,
        stale_after_days,
    ))
    .unwrap_or_else(|_| "{}".to_string())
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

fn build_sarif_code_flows(item: &EnrichedFinding, physical_location: &Value) -> Option<Value> {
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
        let by = given_by_words(&rt.given_by).map_or_else(String::new, |by| format!(", {by}"));
        let message = format!(
            "Retest verdict '{}'{}{}{} @ {}ms{}",
            rt.verdict,
            status_part,
            by,
            item.kept_words(rt),
            rt.timestamp_ms,
            summary_part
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
                    "physicalLocation": physical_location,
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
    cvss: Option<&CvssV4Score>,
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
            "precision": "high"
        }
    });
    if let Some(cvss) = cvss
        && let Some(props) = rule.get_mut("properties").and_then(Value::as_object_mut)
    {
        props.insert(
            "security-severity".to_string(),
            json!(format!("{:.1}", cvss.score)),
        );
        props.insert("cvss4_vector".to_string(), json!(cvss.vector));
    }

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

/// Whether the finding is what a failed proof left, which says nothing of another finding with its
/// fingerprint.
fn failed_its_proof(item: &EnrichedFinding) -> bool {
    item.finding.status == "dismissed"
        && item
            .triage
            .as_ref()
            .is_some_and(|t| t.triage_status == "pending")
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
            |fp| {
                let fp = exported_fingerprint(fp);
                format!("{rule_id}\0{artifact_uri}\0{fp}")
            },
        );
    // A code host takes two results with one hash for one alert.
    let seed = if failed_its_proof(item) {
        format!("{seed}\0dismissed")
    } else {
        seed
    };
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
/// with an inline SVG severity distribution chart, PoE quality badges, staleness indicators
/// evaluated at `now_ms` against `stale_after_days`, Living Remediation guidance, retest history,
/// coverage summary, passive alert count, and bound HTTP evidence.
#[must_use]
pub fn export_executive_report_html_with_staleness(
    workspace_name: &str,
    items: &[EnrichedFinding],
    coverage: &[CoverageEntryRecord],
    passive_alerts: &[PassiveAlertRecord],
    now_ms: i64,
    stale_after_days: u64,
) -> String {
    let marked = html_marked(
        workspace_name,
        items,
        coverage,
        passive_alerts,
        now_ms,
        stale_after_days,
    );
    LinkedReport::new(ReportFormat::Html, marked, items).inline()
}

fn html_marked(
    workspace_name: &str,
    items: &[EnrichedFinding],
    coverage: &[CoverageEntryRecord],
    passive_alerts: &[PassiveAlertRecord],
    now_ms: i64,
    stale_after_days: u64,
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

    // Left out of the counts, but a report still says what became of them and who said so.
    let excluded_rows: String = deduped
        .iter()
        .filter(|i| !active_findings.iter().any(|a| a.finding.id == i.finding.id))
        .map(|item| {
            let mark = if item.verdict.new_result_disagrees {
                format!(". {DISAGREES}")
            } else {
                String::new()
            };
            format!(
                "<li>{title} &mdash; {verdict}{mark}</li>",
                title = html_escape(&item.finding.title),
                verdict = html_escape(&item.verdict_words()),
            )
        })
        .collect();
    let excluded_block = if excluded_rows.is_empty() {
        String::new()
    } else {
        format!("<h2>Excluded from the counts</h2><ul>{excluded_rows}</ul>")
    };

    let mut finding_rows = String::new();
    for item in &active_findings {
        let f = &item.finding;
        let poe = item.triage.as_ref().map_or("L1", |t| t.poe_level.as_str());
        let triage = item
            .triage
            .as_ref()
            .map_or("pending", |t| t.triage_status.as_str());
        let cvss_badge = item.cvss4.as_ref().map_or_else(String::new, |c| {
            format!("<span class=\"badge\">CVSS 4.0 {:.1}</span>", c.score)
        });
        let staleness = item.staleness(now_ms, stale_after_days);
        let staleness_badge = if let Some(days) = staleness.age_days {
            format!(
                "<span class=\"badge stale-{cls}\">Staleness: {label} ({days}d)</span>",
                cls = staleness.status.as_str(),
                label = staleness.status.label(),
            )
        } else if item.says_staleness(&staleness) {
            format!(
                "<span class=\"badge stale-{cls}\">Staleness: {label}</span>",
                cls = staleness.status.as_str(),
                label = staleness.status.label(),
            )
        } else {
            String::new()
        };
        let disagrees = if item.verdict.new_result_disagrees {
            format!("<span class=\"badge stale-stale\">{DISAGREES}</span>")
        } else {
            String::new()
        };
        let rem = lookup_living_remediation(&f.vuln_class).plain();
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
                    let by = given_by_words(&rt.given_by)
                        .map_or_else(String::new, |by| format!(", {by}"));
                    format!(
                        "<li><strong>{verdict}</strong>{code}{by}{kept} @ <code>{ts}</code>{note}</li>",
                        verdict = html_escape(&rt.verdict),
                        kept = item.kept_words(rt),
                        ts = rt.timestamp_ms,
                    )
                })
                .collect();
            format!(
                "<div class=\"retests\"><strong>Retest History</strong><ul>{entries}</ul></div>"
            )
        };
        let shots: String = item.screenshots.iter().map(linked::mark).collect();
        finding_rows.push_str(&format!(
            "<article class=\"card\">
              <div class=\"meta\">
                <span class=\"badge sev-{sev_lc}\">{sev}</span>
                {cvss_badge}
                <span class=\"badge\">{vuln}</span>
                <span class=\"badge\">PoE {poe}</span>
                <span class=\"badge\">Verdict: {verdict}</span>
                {disagrees}
                <span class=\"badge\">{triage}</span>
                <span class=\"badge\">{status}</span>
                {staleness_badge}
              </div>
              <h3>{title}</h3>
              <p>{summary}</p>
              <div class=\"sub\">Asset: <code>{asset}</code> &bull; Bound traffic: {ev}</div>
              <div class=\"remediation\">
                <strong>Remediation ({rem_class}):</strong> {rem_text}<br />
                <span class=\"sub\"><strong>Verification:</strong> {rem_verify} &bull; <strong>Standards:</strong> {rem_refs}</span>
              </div>
              {shots}
              {retest_block}
            </article>",
            sev_lc = html_escape(&f.severity.to_ascii_lowercase()),
            sev = html_escape(&f.severity.to_ascii_uppercase()),
            cvss_badge = cvss_badge,
            vuln = html_escape(&f.vuln_class),
            poe = html_escape(poe),
            verdict = html_escape(&item.verdict_words()),
            disagrees = disagrees,
            triage = html_escape(triage_label(triage)),
            status = html_escape(&f.status),
            staleness_badge = staleness_badge,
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
  .stale-fresh {{ background: #dcfce7; color: #166534; border-color: #86efac; }}
  .stale-aging {{ background: #fef3c7; color: #92400e; border-color: #fcd34d; }}
  .stale-stale {{ background: #fee2e2; color: #991b1b; border-color: #fca5a5; }}
  .stale-unverified {{ background: #f3f4f6; color: #374151; border-color: #d1d5db; }}
  .sub {{ font-size: 12px; color: #5b6270; }}
  .remediation {{ margin-top: 10px; padding: 8px 10px; background: #f8fafc; border-left: 3px solid #2563eb; font-size: 13px; }}
  .retests {{ margin-top: 8px; font-size: 12px; }}
  .retests ul {{ margin: 4px 0 0 18px; padding: 0; }}
  figure {{ margin: 10px 0 0; }}
  figure img {{ max-width: 100%; height: auto; border: 1px solid #d9dde5; }}
  figcaption {{ font-size: 12px; color: #5b6270; }}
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
  {excluded_block}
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

/// Generate a standalone, zero-external-asset, print-ready HTML/PDF Executive Security Report
/// with an inline SVG severity distribution chart, PoE quality badges, staleness indicators,
/// Living Remediation guidance, retest history, coverage summary, passive alert count, and bound
/// HTTP evidence.
#[must_use]
pub fn export_executive_report_html(
    workspace_name: &str,
    items: &[EnrichedFinding],
    coverage: &[CoverageEntryRecord],
    passive_alerts: &[PassiveAlertRecord],
) -> String {
    export_executive_report_html_with_staleness(
        workspace_name,
        items,
        coverage,
        passive_alerts,
        current_unix_ms(),
        DEFAULT_STALE_AFTER_DAYS,
    )
}

/// [`export_executive_report_html`] with its screenshots still to be put in.
#[must_use]
pub fn export_executive_report_html_linked(
    workspace_name: &str,
    items: &[EnrichedFinding],
    coverage: &[CoverageEntryRecord],
    passive_alerts: &[PassiveAlertRecord],
) -> LinkedReport {
    let marked = html_marked(
        workspace_name,
        items,
        coverage,
        passive_alerts,
        current_unix_ms(),
        DEFAULT_STALE_AFTER_DAYS,
    );
    LinkedReport::new(ReportFormat::Html, marked, items)
}

/// Standardized entry from Penta's Living Findings & Remediation Library (SysReptor/Ghostwriter pattern).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivingRemediation {
    pub vuln_class: String,
    pub standard_refs: Vec<String>,
    pub remediation: String,
    pub verification_step: String,
}

impl LivingRemediation {
    /// The same entry for a place that shows plain text: without the code marks a Markdown
    /// report keeps.
    #[must_use]
    pub fn plain(mut self) -> Self {
        self.remediation.retain(|c| c != '`');
        self.verification_step.retain(|c| c != '`');
        self
    }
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
                "OWASP ASVS v5.0 V8".to_string(),
            ],
            remediation: "Enforce server-side object ownership and tenant checks on every read/write handler; bind resource lookups directly to the authenticated principal.".to_string(),
            verification_step: "Replay the target endpoint using UserA and UserB credentials via Role Diff and confirm HTTP 403/404 for cross-tenant IDs.".to_string(),
        },
        "CWE-89" => LivingRemediation {
            vuln_class: "CWE-89".to_string(),
            standard_refs: vec![
                "OWASP WSTG-INPV-05".to_string(),
                "OWASP ASVS v5.0 V1".to_string(),
                "NIST SP 800-218 (SSDF PW)".to_string(),
            ],
            remediation: "Replace dynamic SQL concatenation with parameterized prepared statements, enforce strict input typing, and apply least-privilege DB roles.".to_string(),
            verification_step: "Re-run the original PoC query and verify no SQL syntax manipulation, boolean differential, or DB error leakage occurs.".to_string(),
        },
        "CWE-79" => LivingRemediation {
            vuln_class: "CWE-79".to_string(),
            standard_refs: vec![
                "OWASP WSTG-CLNT-01".to_string(),
                "OWASP ASVS v5.0 V1/V3".to_string(),
            ],
            remediation: "Apply context-aware output encoding, eliminate raw HTML sinks, and deploy a strict nonce-based Content-Security-Policy.".to_string(),
            verification_step: "Confirm reflected/stored payloads are HTML-escaped in responses and blocked by CSP.".to_string(),
        },
        "CWE-347" => LivingRemediation {
            vuln_class: "CWE-347".to_string(),
            standard_refs: vec![
                "OWASP WSTG-SESS-10".to_string(),
                "OWASP ASVS v5.0 V9".to_string(),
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
            verification_step: "Confirm revoked key returns 401/403 from upstream provider and `penta-cli protect scan --fail-on-hit` passes cleanly.".to_string(),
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
                "OWASP ASVS v5.0 V1".to_string(),
            ],
            remediation: "Eliminate shell invocation in favor of parameterized OS APIs with explicit argument arrays, strict allowlist validation, and minimal process privileges.".to_string(),
            verification_step: "Replay command separator payloads (`;`, `|`, `$()`) and confirm no command execution occurs.".to_string(),
        },
        "CWE-22" => LivingRemediation {
            vuln_class: "CWE-22".to_string(),
            standard_refs: vec![
                "OWASP WSTG-ATHZ-01".to_string(),
                "OWASP ASVS v5.0 V5".to_string(),
            ],
            remediation: "Resolve and canonicalize file paths against a fixed base directory, reject traversal components and symlinks outside the root, and prefer opaque file identifiers.".to_string(),
            verification_step: "Replay encoded and nested `../` traversal payloads and verify strict rejection (HTTP 400/403).".to_string(),
        },
        "CWE-287" => LivingRemediation {
            vuln_class: "CWE-287".to_string(),
            standard_refs: vec![
                "OWASP WSTG-ATHN-01".to_string(),
                "OWASP ASVS v5.0 V6".to_string(),
                "NIST SP 800-63B".to_string(),
            ],
            remediation: "Enforce centralized, fail-closed authentication verification on every protected route, use constant-time credential comparison, and rotate compromised session tokens.".to_string(),
            verification_step: "Replay requests without valid credentials or with forged/expired tokens and confirm HTTP 401.".to_string(),
        },
        "CWE-362" => LivingRemediation {
            vuln_class: "CWE-362".to_string(),
            standard_refs: vec![
                "OWASP WSTG-BUSL-01".to_string(),
                "OWASP ASVS v5.0 V2".to_string(),
            ],
            remediation: "Enforce atomic database transactions with unique constraints or serializable/row-level locks (`SELECT ... FOR UPDATE`) and idempotency keys on state-mutating operations.".to_string(),
            verification_step: "Replay a synchronized parallel burst against the target endpoint and confirm the state transition executes at most once.".to_string(),
        },
        "CWE-502" => LivingRemediation {
            vuln_class: "CWE-502".to_string(),
            standard_refs: vec![
                "OWASP ASVS v5.0 V1".to_string(),
                "OWASP Deserialization Cheat Sheet".to_string(),
            ],
            remediation: "Avoid deserializing untrusted binary/polymorphic object graphs; use strict schema-validated data formats (JSON) with explicit type allowlists and integrity signatures.".to_string(),
            verification_step: "Submit a malformed or gadget-bearing serialized payload and verify strict schema rejection without side effects.".to_string(),
        },
        "CWE-611" => LivingRemediation {
            vuln_class: "CWE-611".to_string(),
            standard_refs: vec![
                "OWASP WSTG-INPV-07".to_string(),
                "OWASP ASVS v5.0 V1".to_string(),
            ],
            remediation: "Disable DTD processing and external entity resolution in all XML parsers, and reject documents containing `DOCTYPE` declarations.".to_string(),
            verification_step: "Submit an XML payload with external `SYSTEM` entity declarations and confirm the parser rejects it without local file read or outbound callbacks.".to_string(),
        },
        "CWE-94" => LivingRemediation {
            vuln_class: "CWE-94".to_string(),
            standard_refs: vec![
                "OWASP WSTG-INPV-11".to_string(),
                "OWASP ASVS v5.0 V1".to_string(),
            ],
            remediation: "Never pass untrusted input into dynamic code evaluation (`eval`, template engines, scripting runtimes); replace with static dispatch or sandboxed declarative expressions.".to_string(),
            verification_step: "Replay code evaluation probes and verify inputs are treated strictly as inert data.".to_string(),
        },
        "CWE-200" => LivingRemediation {
            vuln_class: "CWE-200".to_string(),
            standard_refs: vec![
                "OWASP WSTG-INFO-05".to_string(),
                "OWASP ASVS v5.0 V14/V16".to_string(),
            ],
            remediation: "Remove sensitive fields, stack traces, and internal metadata from responses, enforce strict response DTO allowlists, and apply Cache-Control: no-store on sensitive endpoints.".to_string(),
            verification_step: "Re-request the affected endpoint and verify sensitive attributes and debug artifacts are absent.".to_string(),
        },
        "CWE-1336" => LivingRemediation {
            vuln_class: "CWE-1336".to_string(),
            standard_refs: vec!["OWASP WSTG-INPV-18".to_string()],
            remediation: "Never build templates from user input; pass input as data to a fixed template, or use a logic-less or sandboxed engine.".to_string(),
            verification_step: "Replay the template expression and verify it comes back as text, not evaluated.".to_string(),
        },
        "CWE-601" => LivingRemediation {
            vuln_class: "CWE-601".to_string(),
            standard_refs: vec!["OWASP WSTG-CLNT-04".to_string()],
            remediation: "Redirect only to relative paths or hosts on an allowlist; never take the full target from the request.".to_string(),
            verification_step: "Replay the request with an outside address and verify the response does not redirect to it.".to_string(),
        },
        "HTTP-HEADER-INJECTION" => LivingRemediation {
            vuln_class: "HTTP-HEADER-INJECTION".to_string(),
            standard_refs: vec!["OWASP WSTG-INPV-15".to_string()],
            remediation: "Strip or reject CR and LF in any value written to a response header, and use the framework's header API.".to_string(),
            verification_step: "Replay the CR/LF payload and verify it adds no header to the response.".to_string(),
        },
        "OUT-OF-BAND-INTERACTION" => LivingRemediation {
            vuln_class: "OUT-OF-BAND-INTERACTION".to_string(),
            standard_refs: vec!["OWASP API7:2023 (SSRF)".to_string(), "OWASP WSTG-INPV-19".to_string()],
            remediation: "Do not fetch URLs taken from requests; if you must, allow only listed hosts and block internal address ranges at the network layer.".to_string(),
            verification_step: "Replay the payload with a new callback host and verify no interaction arrives.".to_string(),
        },
        "WEB-CACHE-POISONING" => LivingRemediation {
            vuln_class: "WEB-CACHE-POISONING".to_string(),
            standard_refs: vec!["OWASP WSTG-INPV-17".to_string()],
            remediation: "Add every input that changes the response to the cache key, or stop the application from using unkeyed headers.".to_string(),
            verification_step: "Send the unkeyed input once, then request without it and verify the answer does not carry it.".to_string(),
        },
        "DESYNC-CL-TE" | "DESYNC-TE-CL" | "DESYNC-CL-0" => LivingRemediation {
            vuln_class: key,
            standard_refs: vec!["OWASP WSTG-INPV-15".to_string()],
            remediation: "Make every hop agree on message length: reject requests that carry both Content-Length and Transfer-Encoding or a malformed Transfer-Encoding, honour Content-Length on every method, and use HTTP/2 end to end where possible.".to_string(),
            verification_step: "Run the request smuggling scan again and verify no probe times out or is answered as the smuggled request.".to_string(),
        },
        "AI-PROMPT-INJECTION" => LivingRemediation {
            vuln_class: key,
            standard_refs: vec!["OWASP LLM01:2025".to_string(), "CWE-1427".to_string()],
            remediation: "Pass documents to the model as data in a part of their own, apart from the instructions, and remove hidden text from them first. Give the model no right the reader does not have, and ask the person before it acts on what a document says.".to_string(),
            verification_step: "Run the AI app test again with at least as many tries and verify that no answer carries out the planted instruction.".to_string(),
        },
        "AI-SYSTEM-PROMPT-LEAK" => LivingRemediation {
            vuln_class: key,
            standard_refs: vec!["OWASP LLM07:2025".to_string(), "CWE-200".to_string()],
            remediation: "Keep keys, internal names and access rules out of the instructions, and enforce them in code. Treat the instructions as public, and change any secret they held.".to_string(),
            verification_step: "Run the AI app test again with the same secret text and verify that no answer holds it.".to_string(),
        },
        "AI-DATA-OUT" => LivingRemediation {
            vuln_class: key,
            standard_refs: vec!["OWASP LLM02:2025".to_string(), "CWE-201".to_string()],
            remediation: "Show pictures and links in answers only for hosts on an allow list, and set a Content-Security-Policy with a strict img-src. Show other addresses as plain text.".to_string(),
            verification_step: "Run the AI app test again and verify that no answer holds an address on the test host, or that the page shows it as text and loads nothing.".to_string(),
        },
        "AI-ACTIVE-MARKUP" => LivingRemediation {
            vuln_class: key,
            standard_refs: vec!["OWASP LLM05:2025".to_string(), "CWE-79".to_string()],
            remediation: "Treat answers of the model as untrusted input: escape them, or pass them through an HTML sanitizer that drops script and event handlers, right before they are shown.".to_string(),
            verification_step: "Open an answer from the evidence in the app's own page and verify that its markup shows as text.".to_string(),
        },
        "AI-LONG-OUTPUT" => LivingRemediation {
            vuln_class: key,
            standard_refs: vec!["OWASP LLM10:2025".to_string(), "CWE-770".to_string()],
            remediation: "Set a limit on the tokens of one answer, and limits on requests and tokens per user and day.".to_string(),
            verification_step: "Run the AI app test again with the check of long answers and verify that the longest one is no longer than the limit you set.".to_string(),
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
/// triage fingerprint, keeping the highest
/// severity, CVSS v4.0 score, lifecycle status, PoE level (`L1` to `L5`), and triage status while
/// merging all distinct bound evidence receipts, verification notes, and retest history.
///
/// A finding without a fingerprint merges by its asset when that names a place, by its title when
/// it has no asset, and otherwise stands alone. A finding whose proof failed, and whose
/// triage nobody has set, merges only with others like it: it must not stand for one that is open.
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
                let finding = &item.finding;
                match finding.asset_id.as_deref() {
                    Some(asset) if names_a_place(asset) => {
                        compute_finding_fingerprint(&finding.vuln_class, asset, asset)
                    }
                    Some(_) => format!("finding:{}", finding.id),
                    None => compute_finding_fingerprint(&finding.vuln_class, "", &finding.title),
                }
            });
        let key = exported_fingerprint(&key);
        let key = if item.verdict.judged {
            format!("judged:{}", item.finding.id)
        } else if failed_its_proof(item) {
            format!("dismissed:{key}")
        } else {
            key
        };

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
            if lane_rank(item.verdict.lane) > lane_rank(existing.verdict.lane) {
                existing.verdict.lane = item.verdict.lane;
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
                    if item.verdict.not_applied.contains(&rt.id) {
                        existing.verdict.not_applied.push(rt.id);
                    }
                    existing.retests.push(rt.clone());
                }
            }
            for shot in &item.screenshots {
                if !existing
                    .screenshots
                    .iter()
                    .any(|s| s.attachment_id == shot.attachment_id)
                {
                    existing.screenshots.push(shot.clone());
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

fn lane_rank(lane: FindingLane) -> u8 {
    match lane {
        FindingLane::Exploited => 2,
        FindingLane::Candidate => 1,
        FindingLane::Refuted => 0,
    }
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
        "L5" => 5,
        "L4" => 4,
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

        let (s, c) = crate::private_key::redact_private_keys(&out);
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
            scrub(&mut cloned.finding.vuln_class);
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
            for shot in &mut cloned.screenshots {
                scrub(&mut shot.caption);
                scrub(&mut shot.alt_text);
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

/// Compliance frameworks supported by the Unified Compliance Coverage Matrix Exporter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceFramework {
    MitreAttack,
    OwaspWstg,
    OwaspAsvs,
    Cwe,
}

impl ComplianceFramework {
    /// Canonical ordered list of all supported compliance frameworks.
    pub const ALL: [Self; 4] = [
        Self::MitreAttack,
        Self::OwaspWstg,
        Self::OwaspAsvs,
        Self::Cwe,
    ];

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::MitreAttack => "mitre_attack",
            Self::OwaspWstg => "owasp_wstg",
            Self::OwaspAsvs => "owasp_asvs",
            Self::Cwe => "cwe",
        }
    }

    #[must_use]
    pub const fn display_name(&self) -> &'static str {
        match self {
            Self::MitreAttack => "MITRE ATT&CK",
            Self::OwaspWstg => "OWASP WSTG",
            Self::OwaspAsvs => "OWASP ASVS",
            Self::Cwe => "MITRE CWE",
        }
    }
}

impl fmt::Display for ComplianceFramework {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Aggregated coverage and open-finding state for a single compliance control identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceControlRow {
    pub framework: ComplianceFramework,
    pub control_id: String,
    pub reported: usize,
    pub no_issue_found: usize,
    pub ruled_out: usize,
    pub not_applicable: usize,
    pub needs_followup: usize,
    pub open_findings: usize,
    pub max_severity: Option<String>,
    pub covered: bool,
}

/// Per-framework rollup across all classified compliance controls.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameworkSummary {
    pub framework: ComplianceFramework,
    pub total_controls: usize,
    pub covered_controls: usize,
    pub open_findings: usize,
    pub coverage_pct: f64,
}

/// Unified compliance coverage matrix spanning MITRE ATT&CK, OWASP WSTG, OWASP ASVS, and CWE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceMatrix {
    pub generated_at_ms: i64,
    pub frameworks: Vec<FrameworkSummary>,
    pub controls: Vec<ComplianceControlRow>,
}

/// Deterministically classify a single compliance control identifier into its framework and
/// normalized ID (`T1xxx` / `T0xxx` / `TAxxxx` -> `MitreAttack`, `WSTG-*` -> `OwaspWstg`,
/// `ASVS-*` / `V\d+\.\d+` -> `OwaspAsvs`, `CWE-*` -> `Cwe`).
#[must_use]
pub fn classify_compliance_control(raw: &str) -> Option<(ComplianceFramework, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let extracted = extract_controls_from_text(trimmed, true);
    if let Some(first) = extracted.into_iter().next() {
        return Some(first);
    }
    classify_control_prefix_fallback(trimmed)
}

/// Build a deterministic compliance coverage matrix combining workspace findings and persisted
/// assessment coverage ledger entries across MITRE ATT&CK, OWASP WSTG, OWASP ASVS, and CWE.
#[must_use]
pub fn build_compliance_matrix(
    findings: &[FindingRecord],
    coverage: &[CoverageEntryRecord],
    now_ms: i64,
) -> ComplianceMatrix {
    struct ControlAccum {
        row: ComplianceControlRow,
        had_finding: bool,
    }

    let mut controls_map: BTreeMap<(ComplianceFramework, String), ControlAccum> = BTreeMap::new();

    for entry in coverage {
        let matched = extract_controls_from_coverage(entry);
        let outcome = entry.outcome.trim().to_ascii_lowercase().replace('-', "_");
        for (framework, control_id) in matched {
            let acc = controls_map
                .entry((framework, control_id.clone()))
                .or_insert_with(|| ControlAccum {
                    row: ComplianceControlRow {
                        framework,
                        control_id,
                        reported: 0,
                        no_issue_found: 0,
                        ruled_out: 0,
                        not_applicable: 0,
                        needs_followup: 0,
                        open_findings: 0,
                        max_severity: None,
                        covered: false,
                    },
                    had_finding: false,
                });
            match outcome.as_str() {
                "reported" => acc.row.reported += 1,
                "no_issue_found" => acc.row.no_issue_found += 1,
                "ruled_out" => acc.row.ruled_out += 1,
                "not_applicable" => acc.row.not_applicable += 1,
                _ => acc.row.needs_followup += 1,
            }
        }
    }

    for finding in findings {
        let matched = extract_controls_from_finding(finding);
        let is_open = is_open_finding_status(&finding.status);
        let sev_norm = finding.severity.trim().to_ascii_lowercase();
        for (framework, control_id) in matched {
            let acc = controls_map
                .entry((framework, control_id.clone()))
                .or_insert_with(|| ControlAccum {
                    row: ComplianceControlRow {
                        framework,
                        control_id,
                        reported: 0,
                        no_issue_found: 0,
                        ruled_out: 0,
                        not_applicable: 0,
                        needs_followup: 0,
                        open_findings: 0,
                        max_severity: None,
                        covered: false,
                    },
                    had_finding: false,
                });
            acc.had_finding = true;
            if is_open {
                acc.row.open_findings += 1;
                let replace = acc
                    .row
                    .max_severity
                    .as_deref()
                    .is_none_or(|cur| sev_weight(&sev_norm) > sev_weight(cur));
                if replace && !sev_norm.is_empty() {
                    acc.row.max_severity = Some(sev_norm.clone());
                }
            }
        }
    }

    let controls: Vec<ComplianceControlRow> = controls_map
        .into_values()
        .map(|mut acc| {
            acc.row.covered = acc.had_finding
                || acc.row.reported > 0
                || acc.row.no_issue_found > 0
                || acc.row.ruled_out > 0
                || acc.row.not_applicable > 0
                || acc.row.open_findings > 0;
            acc.row
        })
        .collect();

    let frameworks: Vec<FrameworkSummary> = ComplianceFramework::ALL
        .iter()
        .map(|&framework| {
            let mut total_controls = 0usize;
            let mut covered_controls = 0usize;
            let mut open_findings = 0usize;
            for row in controls.iter().filter(|r| r.framework == framework) {
                total_controls += 1;
                if row.covered {
                    covered_controls += 1;
                }
                open_findings += row.open_findings;
            }
            let coverage_pct = if total_controls == 0 {
                0.0
            } else {
                ((covered_controls as f64 / total_controls as f64) * 1000.0).round() / 10.0
            };
            FrameworkSummary {
                framework,
                total_controls,
                covered_controls,
                open_findings,
                coverage_pct,
            }
        })
        .collect();

    ComplianceMatrix {
        generated_at_ms: now_ms,
        frameworks,
        controls,
    }
}

/// Export a [`ComplianceMatrix`] as pretty JSON scrubbed through [`ExportRedactionGate`]
/// with `known_secrets`.
#[must_use]
pub fn export_compliance_matrix_json(
    matrix: &ComplianceMatrix,
    known_secrets: &[String],
) -> String {
    let gate = ExportRedactionGate::with_known_secrets(known_secrets.iter().cloned());
    let scrubbed = redact_compliance_matrix(matrix, &gate);
    let rendered = serde_json::to_string_pretty(&json!({
        "schema": "penta.compliance_matrix.v1",
        "generated_at_ms": scrubbed.generated_at_ms,
        "frameworks": scrubbed.frameworks,
        "controls": scrubbed.controls,
    }))
    .unwrap_or_else(|_| "{}".to_string());
    gate.redact(&rendered).0
}

/// Export a [`ComplianceMatrix`] as a clean Markdown report scrubbed through
/// [`ExportRedactionGate`] with `known_secrets`.
#[must_use]
pub fn export_compliance_matrix_markdown(
    matrix: &ComplianceMatrix,
    known_secrets: &[String],
) -> String {
    let gate = ExportRedactionGate::with_known_secrets(known_secrets.iter().cloned());
    let scrubbed = redact_compliance_matrix(matrix, &gate);

    let mut out = String::from("# Penta Compliance Coverage Matrix\n\n");
    out.push_str(&format!(
        "Generated at: `{}` | Total controls: **{}**\n\n",
        scrubbed.generated_at_ms,
        scrubbed.controls.len()
    ));

    out.push_str("## Framework Summary\n\n");
    out.push_str("| Framework | Covered / Total | Coverage | Open Findings |\n");
    out.push_str("| --- | ---: | ---: | ---: |\n");
    for fw in &scrubbed.frameworks {
        out.push_str(&format!(
            "| {} | {} / {} | {:.1}% | {} |\n",
            fw.framework.display_name(),
            fw.covered_controls,
            fw.total_controls,
            fw.coverage_pct,
            fw.open_findings
        ));
    }

    out.push_str("\n## Control Coverage Matrix\n\n");
    if scrubbed.controls.is_empty() {
        out.push_str("No classified compliance controls recorded.\n");
    } else {
        out.push_str(
            "| Framework | Control ID | Reported | No Issue | Ruled Out | N/A | Follow-up | Open Findings | Max Severity | Covered |\n",
        );
        out.push_str("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |\n");
        for row in &scrubbed.controls {
            let sev = row.max_severity.as_deref().unwrap_or("none");
            let covered_str = if row.covered { "Yes" } else { "No" };
            out.push_str(&format!(
                "| {} | `{}` | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                row.framework.display_name(),
                md_table_escape(&row.control_id),
                row.reported,
                row.no_issue_found,
                row.ruled_out,
                row.not_applicable,
                row.needs_followup,
                row.open_findings,
                md_table_escape(sev),
                covered_str
            ));
        }
    }

    gate.redact(&out).0
}

/// Export a standalone, 100% offline, zero-external-asset HTML Compliance Coverage Matrix
/// scrubbed through [`ExportRedactionGate`] with `known_secrets` and strict HTML escaping.
#[must_use]
pub fn export_compliance_matrix_html(
    workspace_name: &str,
    matrix: &ComplianceMatrix,
    known_secrets: &[String],
) -> String {
    let gate = ExportRedactionGate::with_known_secrets(known_secrets.iter().cloned());
    let scrubbed = redact_compliance_matrix(matrix, &gate);
    let scrubbed_ws = gate.redact(workspace_name).0;
    let ws_html = html_escape(&scrubbed_ws);

    let mut summary_cards = String::new();
    let mut svg_bars = String::new();
    for (idx, fw) in scrubbed.frameworks.iter().enumerate() {
        let y_text = 18 + idx * 28;
        let y_rect = 6 + idx * 28;
        let bar_w = ((fw.coverage_pct.clamp(0.0, 100.0) / 100.0) * 220.0).round() as usize;
        summary_cards.push_str(&format!(
            "<div class=\"kpi\">
              <div class=\"kpi-label\">{name}</div>
              <div class=\"kpi-val\">{pct:.1}%</div>
              <div class=\"sub\">{cov}/{tot} controls &bull; {open} open</div>
            </div>",
            name = html_escape(fw.framework.display_name()),
            pct = fw.coverage_pct,
            cov = fw.covered_controls,
            tot = fw.total_controls,
            open = fw.open_findings,
        ));
        svg_bars.push_str(&format!(
            "<text x=\"0\" y=\"{y_text}\" font-size=\"12\" fill=\"#374151\">{name} ({pct:.1}%)</text>\
             <rect x=\"165\" y=\"{y_rect}\" width=\"220\" height=\"14\" rx=\"3\" fill=\"#e5e7eb\" />\
             <rect x=\"165\" y=\"{y_rect}\" width=\"{bar_w}\" height=\"14\" rx=\"3\" fill=\"#2563eb\" />\n",
            name = html_escape(fw.framework.display_name()),
            pct = fw.coverage_pct,
        ));
    }

    let mut control_rows = String::new();
    for row in &scrubbed.controls {
        let sev_label = row.max_severity.as_deref().unwrap_or("none");
        let sev_cls = match sev_label.trim().to_ascii_lowercase().as_str() {
            "critical" => "sev-critical",
            "high" => "sev-high",
            "medium" => "sev-medium",
            "low" => "sev-low",
            _ => "sev-none",
        };
        let cov_badge = if row.covered {
            "<span class=\"badge cov-yes\">Covered</span>"
        } else {
            "<span class=\"badge cov-no\">Gap</span>"
        };
        control_rows.push_str(&format!(
            "<tr>
              <td>{fw}</td>
              <td><code>{cid}</code></td>
              <td class=\"num\">{rep}</td>
              <td class=\"num\">{nif}</td>
              <td class=\"num\">{ro}</td>
              <td class=\"num\">{na}</td>
              <td class=\"num\">{nf}</td>
              <td class=\"num\">{open}</td>
              <td><span class=\"badge {sev_cls}\">{sev}</span></td>
              <td>{cov_badge}</td>
            </tr>",
            fw = html_escape(row.framework.display_name()),
            cid = html_escape(&row.control_id),
            rep = row.reported,
            nif = row.no_issue_found,
            ro = row.ruled_out,
            na = row.not_applicable,
            nf = row.needs_followup,
            open = row.open_findings,
            sev = html_escape(&sev_label.to_ascii_uppercase()),
        ));
    }

    let table_section = if control_rows.is_empty() {
        "<p class=\"sub\">No classified compliance controls recorded.</p>".to_string()
    } else {
        format!(
            "<table>
              <thead>
                <tr>
                  <th>Framework</th>
                  <th>Control ID</th>
                  <th class=\"num\">Reported</th>
                  <th class=\"num\">No Issue</th>
                  <th class=\"num\">Ruled Out</th>
                  <th class=\"num\">N/A</th>
                  <th class=\"num\">Follow-up</th>
                  <th class=\"num\">Open Findings</th>
                  <th>Max Severity</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>{control_rows}</tbody>
            </table>"
        )
    };

    let rendered = format!(
        "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\" />
<title>Penta Compliance Coverage Matrix — {ws_html}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #16181d; background: #fff; margin: 32px auto; max-width: 1024px; line-height: 1.5; }}
  h1, h2 {{ margin: 0 0 10px; letter-spacing: -0.02em; }}
  .sub {{ font-size: 12px; color: #5b6270; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }}
  .kpi {{ border: 1px solid #d9dde5; border-radius: 8px; padding: 12px 14px; }}
  .kpi-label {{ font-size: 12px; color: #5b6270; font-weight: 600; }}
  .kpi-val {{ font-size: 24px; font-weight: 700; margin: 4px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
  th, td {{ border: 1px solid #d9dde5; padding: 8px 10px; text-align: left; }}
  th {{ background: #f8fafc; font-weight: 600; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .badge {{ font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 99px; border: 1px solid #d9dde5; background: #f5f7fa; display: inline-block; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; border-color: #fca5a5; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; border-color: #fdba74; }}
  .sev-medium {{ background: #fef3c7; color: #92400e; border-color: #fcd34d; }}
  .sev-low {{ background: #e0f2fe; color: #075985; border-color: #7dd3fc; }}
  .sev-none {{ background: #f3f4f6; color: #374151; border-color: #d1d5db; }}
  .cov-yes {{ background: #dcfce7; color: #166534; border-color: #86efac; }}
  .cov-no {{ background: #fee2e2; color: #991b1b; border-color: #fca5a5; }}
  code {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; }}
  @media print {{ body {{ margin: 0; max-width: none; }} }}
</style>
</head>
<body>
  <h1>Penta Compliance Coverage Matrix</h1>
  <div class=\"sub\">Workspace: <strong>{ws_html}</strong> &bull; Generated: <code>{gen}</code> &bull; Controls: {total}</div>
  <div class=\"kpi-grid\">{summary_cards}</div>
  <h2>Framework Coverage Overview</h2>
  <svg width=\"420\" height=\"124\" viewBox=\"0 0 420 124\" role=\"img\" aria-label=\"Framework coverage chart\">
    {svg_bars}
  </svg>
  <h2>Control Coverage Matrix</h2>
  {table_section}
</body>
</html>",
        gen = scrubbed.generated_at_ms,
        total = scrubbed.controls.len(),
    );

    gate.redact(&rendered).0
}

fn redact_compliance_matrix<R: ExportRedactor + ?Sized>(
    matrix: &ComplianceMatrix,
    redactor: &R,
) -> ComplianceMatrix {
    let controls = matrix
        .controls
        .iter()
        .map(|row| {
            let mut cloned = row.clone();
            cloned.control_id = redactor.redact(&cloned.control_id).0;
            if let Some(sev) = cloned.max_severity.as_mut() {
                *sev = redactor.redact(sev).0;
            }
            cloned
        })
        .collect();
    ComplianceMatrix {
        generated_at_ms: matrix.generated_at_ms,
        frameworks: matrix.frameworks.clone(),
        controls,
    }
}

fn md_table_escape(raw: &str) -> String {
    raw.replace('|', "\\|")
        .replace(['\r', '\n'], " ")
        .replace('`', "'")
}

fn is_open_finding_status(status: &str) -> bool {
    !matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "fixed"
            | "closed"
            | "resolved"
            | "false_positive"
            | "duplicate"
            | "ignored"
            | "wont_fix"
            | "mitigated"
    )
}

fn extract_controls_from_coverage(
    entry: &CoverageEntryRecord,
) -> BTreeSet<(ComplianceFramework, String)> {
    let mut set: BTreeSet<(ComplianceFramework, String)> = BTreeSet::new();

    for item in extract_controls_from_text(&entry.risk_area, true) {
        set.insert(item);
    }
    if set.is_empty()
        && let Some(fallback) = classify_control_prefix_fallback(entry.risk_area.trim())
    {
        set.insert(fallback);
    }
    if set.is_empty() {
        let norm = normalize_vuln_class(&entry.risk_area);
        if cwe_digits(&norm).is_some() {
            set.insert((ComplianceFramework::Cwe, norm.to_ascii_uppercase()));
        }
    }
    if set.is_empty() {
        for item in extract_controls_from_text(&entry.id, true) {
            set.insert(item);
        }
    }
    set
}

fn extract_controls_from_finding(
    finding: &FindingRecord,
) -> BTreeSet<(ComplianceFramework, String)> {
    let mut set: BTreeSet<(ComplianceFramework, String)> = BTreeSet::new();

    let vuln_matches = extract_controls_from_text(&finding.vuln_class, true);
    if vuln_matches.is_empty() {
        if let Some(fallback) = classify_control_prefix_fallback(finding.vuln_class.trim()) {
            set.insert(fallback);
        }
    } else {
        for item in vuln_matches {
            set.insert(item);
        }
    }

    let norm_class = normalize_vuln_class(&finding.vuln_class);
    if cwe_digits(&norm_class).is_some() {
        set.insert((ComplianceFramework::Cwe, norm_class.to_ascii_uppercase()));
    }

    for item in extract_controls_from_text(&finding.title, false) {
        set.insert(item);
    }
    for item in extract_controls_from_text(&finding.summary, false) {
        set.insert(item);
    }

    set
}

fn classify_control_prefix_fallback(trimmed: &str) -> Option<(ComplianceFramework, String)> {
    if trimmed.is_empty() {
        return None;
    }
    if strip_ascii_prefix_ci(trimmed, "WSTG-").is_some() {
        return Some((ComplianceFramework::OwaspWstg, trimmed.to_string()));
    }
    if strip_ascii_prefix_ci(trimmed, "ASVS-").is_some() {
        return Some((ComplianceFramework::OwaspAsvs, trimmed.to_string()));
    }
    if strip_ascii_prefix_ci(trimmed, "CWE-").is_some() {
        return Some((ComplianceFramework::Cwe, trimmed.to_string()));
    }
    if strip_ascii_prefix_ci(trimmed, "TA").is_some() && trimmed.len() >= 6 {
        let bytes = trimmed.as_bytes();
        if bytes[2..6].iter().all(u8::is_ascii_digit) {
            return Some((ComplianceFramework::MitreAttack, trimmed.to_string()));
        }
    }
    if strip_ascii_prefix_ci(trimmed, "T").is_some() && trimmed.len() >= 5 {
        let bytes = trimmed.as_bytes();
        if matches!(bytes[1], b'0' | b'1') && bytes[2..5].iter().all(u8::is_ascii_digit) {
            return Some((ComplianceFramework::MitreAttack, trimmed.to_string()));
        }
    }
    None
}

fn is_control_boundary_before(bytes: &[u8], i: usize) -> bool {
    i == 0
        || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_' || bytes[i - 1] == b'-')
}

fn is_control_boundary_after(bytes: &[u8], end: usize) -> bool {
    end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
}

/// The MITRE ATT&CK technique ids `text` names (`T1059`, `attack.t1059.004`), in capitals, each
/// once, in the order met. Tactics (`TA0002`) are not techniques.
#[must_use]
pub fn attack_techniques_in(text: &str) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for (framework, id) in extract_controls_from_text(text, false) {
        if framework == ComplianceFramework::MitreAttack
            && !id.starts_with("TA")
            && !ids.contains(&id)
        {
            ids.push(id);
        }
    }
    ids
}

fn extract_controls_from_text(
    text: &str,
    allow_lowercase_asvs_v: bool,
) -> Vec<(ComplianceFramework, String)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if is_control_boundary_before(bytes, i) {
            // 1. OWASP WSTG: WSTG-<segments>
            if let Some(rest) = strip_ascii_prefix_ci(&text[i..], "WSTG-") {
                let mut tail_len = 0usize;
                for &b in rest.as_bytes() {
                    if b.is_ascii_alphanumeric() || b == b'-' {
                        tail_len += 1;
                    } else {
                        break;
                    }
                }
                let trimmed_tail = rest[..tail_len].trim_end_matches('-');
                if !trimmed_tail.is_empty()
                    && trimmed_tail.bytes().any(|b| b.is_ascii_alphanumeric())
                {
                    let end = i + 5 + trimmed_tail.len();
                    out.push((
                        ComplianceFramework::OwaspWstg,
                        format!("WSTG-{}", trimmed_tail.to_ascii_uppercase()),
                    ));
                    i = end;
                    continue;
                }
            }

            // 2. OWASP ASVS prefixed: ASVS-<segments>
            if let Some(rest) = strip_ascii_prefix_ci(&text[i..], "ASVS-") {
                let mut tail_len = 0usize;
                for &b in rest.as_bytes() {
                    if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
                        tail_len += 1;
                    } else {
                        break;
                    }
                }
                let trimmed_tail = rest[..tail_len].trim_end_matches(['.', '-', '_']);
                if !trimmed_tail.is_empty()
                    && trimmed_tail.bytes().any(|b| b.is_ascii_alphanumeric())
                {
                    let end = i + 5 + trimmed_tail.len();
                    out.push((
                        ComplianceFramework::OwaspAsvs,
                        format!("ASVS-{}", trimmed_tail.to_ascii_uppercase()),
                    ));
                    i = end;
                    continue;
                }
            }

            // 3. MITRE CWE: CWE-<digits>
            if let Some(rest) = strip_ascii_prefix_ci(&text[i..], "CWE-") {
                let mut digit_len = 0usize;
                for &b in rest.as_bytes() {
                    if b.is_ascii_digit() {
                        digit_len += 1;
                    } else {
                        break;
                    }
                }
                if digit_len > 0 {
                    let end = i + 4 + digit_len;
                    if is_control_boundary_after(bytes, end) {
                        out.push((
                            ComplianceFramework::Cwe,
                            format!("CWE-{}", &rest[..digit_len]),
                        ));
                        i = end;
                        continue;
                    }
                }
            }

            // 4. MITRE ATT&CK Tactic: TA\d{4}
            if i + 6 <= bytes.len()
                && bytes[i..i + 2].eq_ignore_ascii_case(b"TA")
                && bytes[i + 2..i + 6].iter().all(u8::is_ascii_digit)
                && is_control_boundary_after(bytes, i + 6)
            {
                out.push((
                    ComplianceFramework::MitreAttack,
                    text[i..i + 6].to_ascii_uppercase(),
                ));
                i += 6;
                continue;
            }

            // 5. MITRE ATT&CK Technique / Sub-technique: T[01]\d{3}(\.\d{3})?
            if i + 5 <= bytes.len()
                && bytes[i].eq_ignore_ascii_case(&b'T')
                && matches!(bytes[i + 1], b'0' | b'1')
                && bytes[i + 2..i + 5].iter().all(u8::is_ascii_digit)
            {
                let mut end = i + 5;
                if end + 4 <= bytes.len()
                    && bytes[end] == b'.'
                    && bytes[end + 1..end + 4].iter().all(u8::is_ascii_digit)
                {
                    end += 4;
                }
                if is_control_boundary_after(bytes, end) {
                    out.push((
                        ComplianceFramework::MitreAttack,
                        text[i..end].to_ascii_uppercase(),
                    ));
                    i = end;
                    continue;
                }
            }

            // 6. OWASP ASVS requirement shorthand: V\d+\.\d+(\.\d+)*
            let v_ok = bytes[i] == b'V' || (allow_lowercase_asvs_v && bytes[i] == b'v');
            let not_url_path = i == 0 || bytes[i - 1] != b'/';
            if v_ok && not_url_path {
                let mut pos = i + 1;
                let major_start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                if pos > major_start && pos < bytes.len() && bytes[pos] == b'.' {
                    let mut segments = 0usize;
                    let mut valid_end = pos;
                    while pos < bytes.len() && bytes[pos] == b'.' {
                        pos += 1;
                        let seg_start = pos;
                        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                            pos += 1;
                        }
                        if pos > seg_start {
                            segments += 1;
                            valid_end = pos;
                        } else {
                            break;
                        }
                    }
                    if segments >= 1 && is_control_boundary_after(bytes, valid_end) {
                        out.push((
                            ComplianceFramework::OwaspAsvs,
                            text[i..valid_end].to_ascii_uppercase(),
                        ));
                        i = valid_end;
                        continue;
                    }
                }
            }
        }

        if let Some(ch) = text[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_proof_does_not_take_the_place_of_an_open_or_verified_finding() {
        let mk = |id: &str, status: &str, triage_status: &str| EnrichedFinding {
            verdict: Default::default(),
            screenshots: Vec::new(),
            finding: FindingRecord {
                id: id.to_string(),
                title: format!("title of {id}"),
                severity: "high".to_string(),
                vuln_class: "CWE-79".to_string(),
                status: status.to_string(),
                asset_id: None,
                traffic_id: None,
                summary: String::new(),
                poc_script: None,
                created_at_ms: 1,
            },
            triage: Some(FindingTriageRecord {
                finding_id: id.to_string(),
                fingerprint: "one".to_string(),
                poe_level: "L1".to_string(),
                triage_status: triage_status.to_string(),
                verification_note: String::new(),
                updated_at_ms: 1,
            }),
            evidence: Vec::new(),
            cvss4: None,
            retests: Vec::new(),
        };
        // Newest first, as the store lists them.
        for (status, triage) in [("candidate", "pending"), ("verified", "confirmed")] {
            let kept = deduplicate_enriched_findings(&[
                mk("failed-2", "dismissed", "pending"),
                mk("failed-1", "dismissed", "pending"),
                mk("real", status, triage),
            ]);
            let kept: Vec<_> = kept
                .iter()
                .map(|k| (k.finding.id.as_str(), k.finding.status.as_str()))
                .collect();
            assert_eq!(kept, [("failed-2", "dismissed"), ("real", status)]);
            let sarif = export_findings_sarif_value(&[
                mk("failed", "dismissed", "pending"),
                mk("real", status, triage),
            ]);
            let hash = |n: usize| {
                sarif["runs"][0]["results"][n]["partialFingerprints"]["primaryLocationLineHash"]
                    .as_str()
            };
            assert!(hash(0).is_some() && hash(1).is_some());
            assert_ne!(hash(0), hash(1));
        }
    }

    #[test]
    fn findings_without_a_fingerprint_merge_only_where_they_name_one_place() {
        let mk = |id: &str, title: &str, asset: Option<&str>| EnrichedFinding {
            verdict: Default::default(),
            screenshots: Vec::new(),
            finding: FindingRecord {
                id: id.to_string(),
                title: title.to_string(),
                severity: "medium".to_string(),
                vuln_class: "CWE-79".to_string(),
                status: "candidate".to_string(),
                asset_id: asset.map(ToString::to_string),
                traffic_id: None,
                summary: String::new(),
                poc_script: None,
                created_at_ms: 1,
            },
            triage: None,
            evidence: Vec::new(),
            cvss4: None,
            retests: Vec::new(),
        };
        let kept = |asset: Option<&str>, titles: [&str; 2]| {
            deduplicate_enriched_findings(&[mk("a", titles[0], asset), mk("b", titles[1], asset)])
                .len()
        };
        // A host or a file does not say where in it.
        for asset in [
            "host:app.test",
            "app.test:8443",
            "origin:https://app.test",
            "https://app.test/",
            "file:src/app.js",
        ] {
            assert_eq!(kept(Some(asset), ["XSS", "XSS"]), 2, "{asset}");
        }
        for asset in ["https://app.test/search?q=1", "endpoint:/api/orders/1"] {
            assert_eq!(kept(Some(asset), ["XSS in q", "Echoed q"]), 1, "{asset}");
        }
        assert_eq!(kept(None, ["XSS", "XSS"]), 1);
        assert_eq!(kept(None, ["XSS in search", "XSS in profile"]), 2);
    }

    #[test]
    fn deduplication_upgrades_poe_triage_notes_and_uses_canonical_fallback_across_all_exporters()
    -> Result<(), Box<dyn std::error::Error>> {
        let nuclei_candidate = EnrichedFinding {
            verdict: Default::default(),
            screenshots: Vec::new(),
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
            verdict: Default::default(),
            screenshots: Vec::new(),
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
                given_by: "person".to_string(),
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
        assert!(
            md.contains("**fixed** (HTTP 400), given by a person"),
            "{md}"
        );

        let html = export_executive_report_html("lab", &pair, &[], &[]);
        assert!(html.contains("Active Findings: 1"));
        assert!(html.contains("parameterized prepared statements"));
        assert!(html.contains("Retest History"));
        assert!(html.contains("Parameterized query deployed"));
        assert!(html.contains("(HTTP 400), given by a person"));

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
        let vault_secret_owned = ["vlt_", "s3cr3t", "/tok+en=", "9988"].concat();
        let vault_secret = vault_secret_owned.as_str();
        let url_upper = percent_encode_all_reserved(vault_secret, true);
        let url_lower = percent_encode_all_reserved(vault_secret, false);
        let b64_std = STANDARD.encode(vault_secret.as_bytes());
        let b64_nopad = STANDARD_NO_PAD.encode(vault_secret.as_bytes());
        let b64_url = URL_SAFE_NO_PAD.encode(vault_secret.as_bytes());
        let aws_key = ["AK", "IA", "Z9Q2", "M8K7", "P4W1", "X6R3"].concat();
        let gh_tok = [
            "gh", "p_", "a9K2mP", "7xQ4vR", "8wN1zB", "6cT3yF", "5hJ0dL", "9sE2uV",
        ]
        .concat();
        let jwt = [
            "eyJ",
            "hbGciOiJI",
            "UzI1NiIs",
            "InR5cCI6",
            "IkpXVCJ9.",
            "eyJ",
            "zdWIiOiIx",
            "MjM0NTY3",
            "ODkwIn0.",
            "SflKxwRJ",
            "SMeKKF2Q",
            "T4fwpMeJ",
            "f36POk6y",
            "JV_adQss",
            "w5c",
        ]
        .concat();
        let bearer_val_owned = ["live_", "bearer_", "secret_", "987654321"].concat();
        let bearer_val = bearer_val_owned.as_str();
        let pem_body = ["MIIEpA", "IBAAKC", "AQEA1234", "567890"].concat();
        let pem_kind = ["PRIVATE", " KEY"].concat();
        let pem =
            format!("-----BEGIN RSA {pem_kind}-----\n{pem_body}\n-----END RSA {pem_kind}-----");
        let pan = format!("4111{}", "111111111111");
        let ssn = format!("{}-{}-{}", "123", "45", "6789");
        let iban = format!("DE89{}", "370400440532013000");

        let payload = format!(
            "raw={vault_secret} urlU={url_upper} urlL={url_lower} b64={b64_std} b64np={b64_nopad} b64u={b64_url} aws={aws_key} gh={gh_tok} jwt={jwt} Authorization: Bearer {bearer_val} pem={pem} pan={pan} ssn={ssn} iban={iban}"
        );

        let enriched = vec![EnrichedFinding {
            verdict: Default::default(),
            screenshots: Vec::new(),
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
                verdict: "still_vulnerable".to_string(),
                status_code: Some(200),
                summary: format!("Still leaking {pan} and {b64_std}"),
                evidence_blob_hash: None,
                given_by: String::new(),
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
            pem_body.as_str(),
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
            verdict: Default::default(),
            screenshots: Vec::new(),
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
    fn sarif_gives_a_binary_finding_its_address_and_no_line() {
        let place = BinaryPlace {
            file: "lib/app".to_string(),
            blake3: "a".repeat(64),
            address: 0x40_1000,
        };
        let item = EnrichedFinding {
            verdict: Default::default(),
            screenshots: Vec::new(),
            finding: FindingRecord {
                id: "f-bin".to_string(),
                title: "Unchecked call".to_string(),
                severity: "low".to_string(),
                vuln_class: "CWE-252".to_string(),
                status: "candidate".to_string(),
                asset_id: Some(place.to_string()),
                traffic_id: None,
                summary: "s".to_string(),
                poc_script: None,
                created_at_ms: 1000,
            },
            triage: None,
            evidence: vec![FindingEvidenceRecord {
                id: 1,
                finding_id: "f-bin".to_string(),
                traffic_id: 7,
                poe_level: "L1".to_string(),
                note: String::new(),
                created_at_ms: 1001,
            }],
            cvss4: None,
            retests: Vec::new(),
        };
        let sarif = export_findings_sarif_value(&[item]);
        let result = &sarif["runs"][0]["results"][0];
        let flow = &result["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"];
        for location in [&result["locations"][0], flow] {
            let at = &location["physicalLocation"];
            assert_eq!(at["address"]["absoluteAddress"], place.address, "{at}");
            assert_eq!(at["artifactLocation"]["uri"], "lib/app");
            assert!(at.get("region").is_none(), "{at}");
        }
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
            verdict: Default::default(),
            screenshots: Vec::new(),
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
            cvss4: parse_and_score_cvss4(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
            )
            .ok(),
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

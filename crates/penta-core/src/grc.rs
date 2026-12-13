//! Governance, Risk & Compliance (GRC): Compliance-as-Code Control-Drift Snapshots,
//! Evidence-Backed TPRM Questionnaire Drafting, OWASP SAMM & NIST CSF 2.0 Maturity Scorecards,
//! Formal Retest Attestation Letters, and XSS-safe, Secret-Redacted Board-Ready Exports.
//!
//! Security & integrity guarantees:
//! - TPRM questionnaire drafting strictly cites verified workspace evidence (`blake3_digest`
//!   present) and marks unverified questions [`QuestionnaireAnswerStatus::NotEvidenced`] with an
//!   explicit non-hallucination disclosure.
//! - Retest attestations compute a deterministic domain-separated BLAKE3 digest
//!   (`RETEST_ATTESTATION_DOMAIN`) over canonical redacted content.
//! - All Markdown and HTML exports enforce [`crate::export::ExportRedactionGate`] + PII/email
//!   redaction (`crate::privacy_export::redact_privacy_text`) and verify zero raw secrets/PII
//!   remain prior to return.
//! - All HTML exports escape every interpolated field via [`crate::triage::escape_html`]
//!   (`&`, `<`, `>`, `"`, `'`) to prevent XSS injection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::export::{ExportRedactionGate, ExportRedactor};
use crate::privacy_export::{
    PrivacyExportError, assert_no_raw_pii_or_secrets, redact_privacy_text,
};
use crate::triage::{escape_html, sanitize_markdown_cell};

/// Domain separator for deterministic BLAKE3 formal retest attestation digests.
pub const RETEST_ATTESTATION_DOMAIN: &str = "penta:retest-attestation:v1";

/// Maximum control records accepted in a single [`ComplianceSnapshot`].
pub const MAX_GRC_CONTROLS: usize = 5_000;

/// Maximum questions accepted in a single TPRM questionnaire drafting call.
pub const MAX_GRC_QUESTIONS: usize = 2_000;

/// Maximum verified evidence records accepted in a single TPRM drafting call.
pub const MAX_GRC_EVIDENCE_RECORDS: usize = 5_000;

/// Maximum findings accepted in a single [`RetestAttestationInput`].
pub const MAX_GRC_FINDINGS: usize = 2_000;

/// Maximum byte length accepted for any single GRC text field (`16 KiB`).
pub const MAX_GRC_FIELD_BYTES: usize = 16_384;

/// Errors returned by GRC compliance diffing, TPRM drafting, maturity scoring, and exports.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum GrcError {
    #[error("required GRC field '{field}' must not be empty")]
    EmptyField { field: &'static str },
    #[error("GRC field '{field}' exceeds maximum length ({len} > {max} bytes)")]
    FieldTooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("GRC collection '{kind}' exceeds maximum bound ({count} > max {max})")]
    LimitExceeded {
        kind: &'static str,
        count: usize,
        max: usize,
    },
    #[error(
        "invalid maturity score for '{metric}': {value} (must be finite and within {min}..={max})"
    )]
    InvalidScore {
        metric: String,
        value: f64,
        min: f64,
        max: f64,
    },
    #[error("compliance snapshot framework mismatch: baseline is {baseline}, current is {current}")]
    FrameworkMismatch {
        baseline: ComplianceFramework,
        current: ComplianceFramework,
    },
    #[error("unredacted sensitive data detected in GRC export ({category})")]
    UnredactedSensitiveData { category: String },
    #[error("duplicate maturity score entry for '{framework}' function '{function}'")]
    DuplicateFunction {
        framework: &'static str,
        function: String,
    },
    #[error(
        "invalid BLAKE3 digest for evidence '{evidence_id}': must be 64 lowercase hexadecimal characters [0-9a-f]"
    )]
    InvalidDigest { evidence_id: String },
}

// ============================================================================
// 1. Compliance-as-Code Control-Drift Snapshots
// ============================================================================

/// Supported security compliance frameworks for Control-Drift snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceFramework {
    Soc2,
    Iso27001,
    PciDss,
    Hipaa,
    Cmmc,
}

impl ComplianceFramework {
    /// Stable machine-readable identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Soc2 => "soc2",
            Self::Iso27001 => "iso_27001",
            Self::PciDss => "pci_dss",
            Self::Hipaa => "hipaa",
            Self::Cmmc => "cmmc",
        }
    }

    /// Human-readable framework name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Soc2 => "SOC 2 Type II",
            Self::Iso27001 => "ISO/IEC 27001",
            Self::PciDss => "PCI DSS v4.0",
            Self::Hipaa => "HIPAA Security Rule",
            Self::Cmmc => "CMMC 2.0",
        }
    }
}

impl fmt::Display for ComplianceFramework {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Evaluation status for a single compliance control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    Pass,
    Fail,
    Partial,
    NotApplicable,
    NotEvidenced,
}

impl ControlStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Partial => "partial",
            Self::NotApplicable => "not_applicable",
            Self::NotEvidenced => "not_evidenced",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Fail => "Fail",
            Self::Partial => "Partial",
            Self::NotApplicable => "Not Applicable",
            Self::NotEvidenced => "Not Evidenced",
        }
    }

    /// Ordinal health rank among applicable states (`Fail < NotEvidenced < Partial < Pass`).
    const fn applicable_rank(self) -> Option<u8> {
        match self {
            Self::Fail => Some(0),
            Self::NotEvidenced => Some(1),
            Self::Partial => Some(2),
            Self::Pass => Some(3),
            Self::NotApplicable => None,
        }
    }
}

impl fmt::Display for ControlStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single evaluated compliance control inside a [`ComplianceSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRecord {
    pub control_id: String,
    pub title: String,
    pub status: ControlStatus,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

/// Point-in-time snapshot of compliance control posture for one framework.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceSnapshot {
    pub snapshot_id: String,
    pub framework: ComplianceFramework,
    pub captured_at: String,
    pub controls: Vec<ControlRecord>,
}

impl ComplianceSnapshot {
    /// Percentage (`0.0..=100.0`) of applicable controls (`status != NotApplicable`) in `Pass`.
    #[must_use]
    pub fn pass_rate(&self) -> f64 {
        let mut applicable = 0usize;
        let mut passed = 0usize;
        for ctrl in &self.controls {
            if ctrl.status != ControlStatus::NotApplicable {
                applicable += 1;
                if ctrl.status == ControlStatus::Pass {
                    passed += 1;
                }
            }
        }
        if applicable == 0 {
            return 0.0;
        }
        round_two_decimals((passed as f64 / applicable as f64) * 100.0)
    }
}

/// Direction of change for a drifted compliance control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlDriftKind {
    Regressed,
    Improved,
    StatusChanged,
    Added,
    Removed,
}

impl ControlDriftKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regressed => "regressed",
            Self::Improved => "improved",
            Self::StatusChanged => "status_changed",
            Self::Added => "added",
            Self::Removed => "removed",
        }
    }
}

/// Individual control transition detected between two compliance snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDriftItem {
    pub control_id: String,
    pub title: String,
    pub drift_kind: ControlDriftKind,
    pub baseline_status: Option<ControlStatus>,
    pub current_status: Option<ControlStatus>,
    pub detail: String,
}

/// Deterministic control-drift comparison between a baseline and current [`ComplianceSnapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlDriftReport {
    pub framework: ComplianceFramework,
    pub baseline_snapshot_id: String,
    pub current_snapshot_id: String,
    pub baseline_pass_rate: f64,
    pub current_pass_rate: f64,
    pub pass_rate_delta: f64,
    pub regressions: Vec<ControlDriftItem>,
    pub improvements: Vec<ControlDriftItem>,
    pub added_controls: Vec<ControlDriftItem>,
    pub removed_controls: Vec<ControlDriftItem>,
    pub unchanged_count: usize,
    pub drift_items: Vec<ControlDriftItem>,
}

/// Compare `baseline` and `current` compliance snapshots, detecting regressions, improvements,
/// newly added/removed controls, and the overall pass-rate delta.
pub fn diff_compliance_snapshots(
    baseline: &ComplianceSnapshot,
    current: &ComplianceSnapshot,
) -> Result<ControlDriftReport, GrcError> {
    if baseline.framework != current.framework {
        return Err(GrcError::FrameworkMismatch {
            baseline: baseline.framework,
            current: current.framework,
        });
    }
    if baseline.controls.len() > MAX_GRC_CONTROLS {
        return Err(GrcError::LimitExceeded {
            kind: "baseline.controls",
            count: baseline.controls.len(),
            max: MAX_GRC_CONTROLS,
        });
    }
    if current.controls.len() > MAX_GRC_CONTROLS {
        return Err(GrcError::LimitExceeded {
            kind: "current.controls",
            count: current.controls.len(),
            max: MAX_GRC_CONTROLS,
        });
    }

    let mut base_map: BTreeMap<&str, &ControlRecord> = BTreeMap::new();
    for ctrl in &baseline.controls {
        base_map.insert(ctrl.control_id.as_str(), ctrl);
    }
    let mut curr_map: BTreeMap<&str, &ControlRecord> = BTreeMap::new();
    for ctrl in &current.controls {
        curr_map.insert(ctrl.control_id.as_str(), ctrl);
    }

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(base_map.keys().copied());
    all_ids.extend(curr_map.keys().copied());

    let mut regressions = Vec::new();
    let mut improvements = Vec::new();
    let mut added_controls = Vec::new();
    let mut removed_controls = Vec::new();
    let mut drift_items = Vec::new();
    let mut unchanged_count = 0usize;

    for id in all_ids {
        match (base_map.get(id), curr_map.get(id)) {
            (Some(base), Some(curr)) => {
                if base.status == curr.status {
                    unchanged_count += 1;
                    continue;
                }
                let kind = classify_control_transition(base.status, curr.status);
                let item = ControlDriftItem {
                    control_id: curr.control_id.clone(),
                    title: curr.title.clone(),
                    drift_kind: kind,
                    baseline_status: Some(base.status),
                    current_status: Some(curr.status),
                    detail: format!(
                        "{} transitioned from {} to {}",
                        curr.control_id,
                        base.status.label(),
                        curr.status.label()
                    ),
                };
                match kind {
                    ControlDriftKind::Regressed => regressions.push(item.clone()),
                    ControlDriftKind::Improved => improvements.push(item.clone()),
                    ControlDriftKind::StatusChanged
                    | ControlDriftKind::Added
                    | ControlDriftKind::Removed => {}
                }
                drift_items.push(item);
            }
            (None, Some(curr)) => {
                let item = ControlDriftItem {
                    control_id: curr.control_id.clone(),
                    title: curr.title.clone(),
                    drift_kind: ControlDriftKind::Added,
                    baseline_status: None,
                    current_status: Some(curr.status),
                    detail: format!(
                        "Control {} added with status {}",
                        curr.control_id,
                        curr.status.label()
                    ),
                };
                added_controls.push(item.clone());
                drift_items.push(item);
            }
            (Some(base), None) => {
                let item = ControlDriftItem {
                    control_id: base.control_id.clone(),
                    title: base.title.clone(),
                    drift_kind: ControlDriftKind::Removed,
                    baseline_status: Some(base.status),
                    current_status: None,
                    detail: format!(
                        "Control {} removed (previously {})",
                        base.control_id,
                        base.status.label()
                    ),
                };
                removed_controls.push(item.clone());
                drift_items.push(item);
            }
            (None, None) => {}
        }
    }

    let baseline_pass_rate = baseline.pass_rate();
    let current_pass_rate = current.pass_rate();
    let pass_rate_delta = round_two_decimals(current_pass_rate - baseline_pass_rate);

    Ok(ControlDriftReport {
        framework: baseline.framework,
        baseline_snapshot_id: baseline.snapshot_id.clone(),
        current_snapshot_id: current.snapshot_id.clone(),
        baseline_pass_rate,
        current_pass_rate,
        pass_rate_delta,
        regressions,
        improvements,
        added_controls,
        removed_controls,
        unchanged_count,
        drift_items,
    })
}

fn classify_control_transition(
    baseline: ControlStatus,
    current: ControlStatus,
) -> ControlDriftKind {
    match (baseline.applicable_rank(), current.applicable_rank()) {
        (Some(b), Some(c)) if c < b => ControlDriftKind::Regressed,
        (Some(b), Some(c)) if c > b => ControlDriftKind::Improved,
        (None, Some(c)) => {
            if c >= 2 {
                ControlDriftKind::Improved
            } else {
                ControlDriftKind::Regressed
            }
        }
        _ => ControlDriftKind::StatusChanged,
    }
}

// ============================================================================
// 2. Evidence-Backed TPRM / Security Questionnaire Drafter
// ============================================================================

/// Cryptographically referenced verified workspace evidence item for TPRM drafting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedEvidenceRecord {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub control_ids: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub blake3_digest: String,
    pub verified_at: String,
    pub summary: String,
}

/// Single security/vendor questionnaire prompt with required controls and/or evidence tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionnaireQuestion {
    pub id: String,
    pub prompt: String,
    #[serde(default)]
    pub required_control_ids: Vec<String>,
    #[serde(default)]
    pub required_tags: Vec<String>,
}

/// Evidence backing classification for a drafted questionnaire answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionnaireAnswerStatus {
    Evidenced,
    PartiallyEvidenced,
    NotEvidenced,
}

impl QuestionnaireAnswerStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evidenced => "evidenced",
            Self::PartiallyEvidenced => "partially_evidenced",
            Self::NotEvidenced => "not_evidenced",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Evidenced => "Evidenced",
            Self::PartiallyEvidenced => "Partially Evidenced",
            Self::NotEvidenced => "Not Evidenced",
        }
    }
}

impl fmt::Display for QuestionnaireAnswerStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Evidence-backed draft answer for one TPRM / security questionnaire item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionnaireDraftAnswer {
    pub question_id: String,
    pub prompt: String,
    pub status: QuestionnaireAnswerStatus,
    pub draft_response: String,
    pub matched_evidence_ids: Vec<String>,
    pub matched_control_ids: Vec<String>,
    pub missing_control_ids: Vec<String>,
    pub matched_tags: Vec<String>,
    pub missing_tags: Vec<String>,
    pub evidence_digests: Vec<String>,
}

/// Aggregated evidence-backed TPRM questionnaire report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TprmQuestionnaireReport {
    pub total_questions: usize,
    pub evidenced_count: usize,
    pub partially_evidenced_count: usize,
    pub not_evidenced_count: usize,
    pub answers: Vec<QuestionnaireDraftAnswer>,
}

/// Draft evidence-backed TPRM security questionnaire responses strictly from verified workspace
/// evidence records.
///
/// Evidence records with empty `id` or empty `blake3_digest` are ignored as unverified.
/// Any non-empty `blake3_digest` must be a valid 64-character lowercase hexadecimal BLAKE3 digest
/// (`[0-9a-f]`); malformed digests fail closed with [`GrcError::InvalidDigest`].
/// Whenever no matching verified evidence exists for a question, the answer is strictly marked
/// [`QuestionnaireAnswerStatus::NotEvidenced`] and explicitly states that no verified workspace
/// evidence exists (never fabricating compliance claims).
pub fn draft_tprm_questionnaire(
    questions: &[QuestionnaireQuestion],
    evidence: &[VerifiedEvidenceRecord],
) -> Result<TprmQuestionnaireReport, GrcError> {
    if questions.len() > MAX_GRC_QUESTIONS {
        return Err(GrcError::LimitExceeded {
            kind: "questions",
            count: questions.len(),
            max: MAX_GRC_QUESTIONS,
        });
    }
    if evidence.len() > MAX_GRC_EVIDENCE_RECORDS {
        return Err(GrcError::LimitExceeded {
            kind: "evidence",
            count: evidence.len(),
            max: MAX_GRC_EVIDENCE_RECORDS,
        });
    }

    // Validate all non-empty BLAKE3 digests strictly and pre-index verified evidence in O(E)
    // by normalized control ID and normalized tag to avoid O(Q * E) matching.
    let mut verified: Vec<&VerifiedEvidenceRecord> = Vec::with_capacity(evidence.len());
    let mut by_control: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_tag: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for rec in evidence {
        if rec.blake3_digest.trim().is_empty() {
            continue;
        }
        if !is_valid_blake3_hex(&rec.blake3_digest) {
            return Err(GrcError::InvalidDigest {
                evidence_id: rec.id.clone(),
            });
        }
        if rec.id.trim().is_empty() {
            continue;
        }
        let idx = verified.len();
        verified.push(rec);

        let mut seen_controls: BTreeSet<String> = BTreeSet::new();
        for cid in &rec.control_ids {
            let norm = normalize_key(cid);
            if !norm.is_empty() && seen_controls.insert(norm.clone()) {
                by_control.entry(norm).or_default().push(idx);
            }
        }
        let mut seen_tags: BTreeSet<String> = BTreeSet::new();
        for tag in &rec.tags {
            let norm = normalize_key(tag);
            if !norm.is_empty() && seen_tags.insert(norm.clone()) {
                by_tag.entry(norm).or_default().push(idx);
            }
        }
    }

    let mut answers = Vec::with_capacity(questions.len());
    let mut evidenced_count = 0usize;
    let mut partially_evidenced_count = 0usize;
    let mut not_evidenced_count = 0usize;

    for q in questions {
        let req_controls: Vec<String> = dedup_non_empty(&q.required_control_ids);
        let req_tags: Vec<String> = dedup_non_empty(&q.required_tags);

        if req_controls.is_empty() && req_tags.is_empty() {
            not_evidenced_count += 1;
            answers.push(QuestionnaireDraftAnswer {
                question_id: q.id.clone(),
                prompt: q.prompt.clone(),
                status: QuestionnaireAnswerStatus::NotEvidenced,
                draft_response: "Not evidenced: no verified workspace evidence exists for this question (no required control IDs or evidence tags were mapped). Manual verification is required.".to_string(),
                matched_evidence_ids: Vec::new(),
                matched_control_ids: Vec::new(),
                missing_control_ids: Vec::new(),
                matched_tags: Vec::new(),
                missing_tags: Vec::new(),
                evidence_digests: Vec::new(),
            });
            continue;
        }

        let mut matched_indices: BTreeSet<usize> = BTreeSet::new();
        let mut matched_control_ids = Vec::new();
        let mut missing_control_ids = Vec::new();
        for cid in &req_controls {
            let norm = normalize_key(cid);
            if let Some(indices) = by_control.get(&norm) {
                matched_control_ids.push(cid.clone());
                matched_indices.extend(indices.iter().copied());
            } else {
                missing_control_ids.push(cid.clone());
            }
        }

        let mut matched_tags = Vec::new();
        let mut missing_tags = Vec::new();
        for tag in &req_tags {
            let norm = normalize_key(tag);
            if let Some(indices) = by_tag.get(&norm) {
                matched_tags.push(tag.clone());
                matched_indices.extend(indices.iter().copied());
            } else {
                missing_tags.push(tag.clone());
            }
        }

        let matched_records: Vec<&VerifiedEvidenceRecord> = matched_indices
            .into_iter()
            .filter_map(|idx| verified.get(idx).copied())
            .collect();

        let matched_evidence_ids: Vec<String> =
            matched_records.iter().map(|r| r.id.clone()).collect();
        let evidence_digests: Vec<String> = matched_records
            .iter()
            .map(|r| r.blake3_digest.clone())
            .collect();

        let status = if matched_records.is_empty() {
            not_evidenced_count += 1;
            QuestionnaireAnswerStatus::NotEvidenced
        } else if missing_control_ids.is_empty() && missing_tags.is_empty() {
            evidenced_count += 1;
            QuestionnaireAnswerStatus::Evidenced
        } else {
            partially_evidenced_count += 1;
            QuestionnaireAnswerStatus::PartiallyEvidenced
        };

        let draft_response = match status {
            QuestionnaireAnswerStatus::NotEvidenced => format!(
                "Not evidenced: no verified workspace evidence exists for required controls [{}] or tags [{}]. Manual verification and evidence collection are required before responding.",
                join_or_none(&req_controls),
                join_or_none(&req_tags),
            ),
            QuestionnaireAnswerStatus::Evidenced => {
                let citations = matched_records
                    .iter()
                    .map(|r| {
                        format!(
                            "{} ({}, verified {}, blake3:{}): {}",
                            r.id,
                            r.title,
                            r.verified_at,
                            short_digest(&r.blake3_digest),
                            r.summary.trim()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                format!("Evidenced by verified workspace artifacts: {citations}")
            }
            QuestionnaireAnswerStatus::PartiallyEvidenced => {
                let citations = matched_records
                    .iter()
                    .map(|r| {
                        format!(
                            "{} ({}, verified {}, blake3:{}): {}",
                            r.id,
                            r.title,
                            r.verified_at,
                            short_digest(&r.blake3_digest),
                            r.summary.trim()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                format!(
                    "Partially evidenced by verified workspace artifacts: {citations}. Missing verified evidence for controls [{}] and tags [{}].",
                    join_or_none(&missing_control_ids),
                    join_or_none(&missing_tags),
                )
            }
        };

        answers.push(QuestionnaireDraftAnswer {
            question_id: q.id.clone(),
            prompt: q.prompt.clone(),
            status,
            draft_response,
            matched_evidence_ids,
            matched_control_ids,
            missing_control_ids,
            matched_tags,
            missing_tags,
            evidence_digests,
        });
    }

    Ok(TprmQuestionnaireReport {
        total_questions: answers.len(),
        evidenced_count,
        partially_evidenced_count,
        not_evidenced_count,
        answers,
    })
}

// ============================================================================
// 3. OWASP SAMM & NIST CSF 2.0 Maturity Scorecard
// ============================================================================

/// OWASP Software Assurance Maturity Model (SAMM v2) business functions (`0.0..=3.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SammFunction {
    Governance,
    Design,
    Implementation,
    Verification,
    Operations,
}

impl SammFunction {
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Governance,
            Self::Design,
            Self::Implementation,
            Self::Verification,
            Self::Operations,
        ]
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Governance => "governance",
            Self::Design => "design",
            Self::Implementation => "implementation",
            Self::Verification => "verification",
            Self::Operations => "operations",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Governance => "Governance",
            Self::Design => "Design",
            Self::Implementation => "Implementation",
            Self::Verification => "Verification",
            Self::Operations => "Operations",
        }
    }

    const fn guidance(self) -> &'static str {
        match self {
            Self::Governance => {
                "Formalize AppSec strategy, policy-as-code metrics, and security champion training."
            }
            Self::Design => {
                "Institutionalize threat modeling, security requirements, and architecture reviews."
            }
            Self::Implementation => {
                "Enforce hardened build pipelines, signed SBOMs, and standardized defect management."
            }
            Self::Verification => {
                "Expand continuous security testing, requirements-driven checks, and architecture verification."
            }
            Self::Operations => {
                "Strengthen incident detection playbooks, environment hardening, and operational patch SLAs."
            }
        }
    }
}

impl fmt::Display for SammFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// NIST Cybersecurity Framework (CSF) 2.0 core functions (`1.0..=4.0` implementation tiers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NistCsfFunction {
    Govern,
    Identify,
    Protect,
    Detect,
    Respond,
    Recover,
}

impl NistCsfFunction {
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Govern,
            Self::Identify,
            Self::Protect,
            Self::Detect,
            Self::Respond,
            Self::Recover,
        ]
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Govern => "govern",
            Self::Identify => "identify",
            Self::Protect => "protect",
            Self::Detect => "detect",
            Self::Respond => "respond",
            Self::Recover => "recover",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Govern => "Govern (GV)",
            Self::Identify => "Identify (ID)",
            Self::Protect => "Protect (PR)",
            Self::Detect => "Detect (DE)",
            Self::Respond => "Respond (RS)",
            Self::Recover => "Recover (RC)",
        }
    }

    const fn guidance(self) -> &'static str {
        match self {
            Self::Govern => {
                "Align enterprise risk appetite, third-party supply-chain oversight, and board KPIs."
            }
            Self::Identify => {
                "Maintain an automated asset inventory, data classification, and continuous risk register."
            }
            Self::Protect => {
                "Enforce phishing-resistant MFA, least-privilege IAM, and encryption-in-transit/at-rest."
            }
            Self::Detect => {
                "Deploy continuous telemetry correlation and regularly validate detection engineering rules."
            }
            Self::Respond => {
                "Automate containment playbooks, escalation paths, and tabletop incident exercises."
            }
            Self::Recover => {
                "Verify immutable backups, RTO/RPO drills, and post-incident recovery attestations."
            }
        }
    }
}

impl fmt::Display for NistCsfFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const fn default_weight() -> f64 {
    1.0
}

const fn default_samm_target() -> f64 {
    2.0
}

const fn default_csf_target() -> f64 {
    3.0
}

/// Weighted OWASP SAMM function score (`0.0..=3.0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SammFunctionScore {
    pub function: SammFunction,
    pub score: f64,
    #[serde(default = "default_weight")]
    pub weight: f64,
}

/// Weighted NIST CSF 2.0 function implementation tier (`1.0..=4.0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NistCsfFunctionScore {
    pub function: NistCsfFunction,
    pub tier: f64,
    #[serde(default = "default_weight")]
    pub weight: f64,
}

/// Input payload for [`compute_maturity_scorecard`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MaturityScorecardInput {
    pub organization: String,
    pub assessment_date: String,
    pub samm_scores: Vec<SammFunctionScore>,
    pub nist_csf_scores: Vec<NistCsfFunctionScore>,
    #[serde(default = "default_samm_target")]
    pub samm_target: f64,
    #[serde(default = "default_csf_target")]
    pub csf_target: f64,
}

/// Prioritized maturity remediation item for functions below their target threshold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MaturityGapRecommendation {
    pub framework: String,
    pub function: String,
    pub current_score: f64,
    pub target_score: f64,
    pub gap: f64,
    pub priority: String,
    pub recommendation: String,
}

/// Combined OWASP SAMM & NIST CSF 2.0 maturity scorecard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MaturityScorecard {
    pub organization: String,
    pub assessment_date: String,
    pub samm_per_function: BTreeMap<SammFunction, f64>,
    pub csf_per_function: BTreeMap<NistCsfFunction, f64>,
    pub overall_samm_score: f64,
    pub overall_csf_tier: f64,
    pub samm_maturity_tier: String,
    pub csf_maturity_tier: String,
    pub maturity_tier_label: String,
    pub gap_recommendations: Vec<MaturityGapRecommendation>,
}

/// Validate and compute an OWASP SAMM (`0.0..=3.0`) and NIST CSF 2.0 (`1.0..=4.0`) maturity
/// scorecard with weighted overall scores, tier classifications, and prioritized gap guidance.
pub fn compute_maturity_scorecard(
    input: &MaturityScorecardInput,
) -> Result<MaturityScorecard, GrcError> {
    validate_non_empty_field("organization", &input.organization)?;
    validate_non_empty_field("assessment_date", &input.assessment_date)?;
    validate_bounded_score("samm_target", input.samm_target, 0.0, 3.0)?;
    validate_bounded_score("csf_target", input.csf_target, 1.0, 4.0)?;

    if input.samm_scores.is_empty() {
        return Err(GrcError::EmptyField {
            field: "samm_scores",
        });
    }
    if input.nist_csf_scores.is_empty() {
        return Err(GrcError::EmptyField {
            field: "nist_csf_scores",
        });
    }

    let mut samm_per_function: BTreeMap<SammFunction, f64> = BTreeMap::new();
    let mut samm_weighted_sum = 0.0_f64;
    let mut samm_weight_total = 0.0_f64;

    for entry in &input.samm_scores {
        validate_bounded_score(
            &format!("samm.{}", entry.function.as_str()),
            entry.score,
            0.0,
            3.0,
        )?;
        validate_positive_weight(
            &format!("samm.{}.weight", entry.function.as_str()),
            entry.weight,
        )?;
        if samm_per_function
            .insert(entry.function, round_two_decimals(entry.score))
            .is_some()
        {
            return Err(GrcError::DuplicateFunction {
                framework: "OWASP SAMM",
                function: entry.function.as_str().to_string(),
            });
        }
        samm_weighted_sum += entry.score * entry.weight;
        samm_weight_total += entry.weight;
    }

    let mut csf_per_function: BTreeMap<NistCsfFunction, f64> = BTreeMap::new();
    let mut csf_weighted_sum = 0.0_f64;
    let mut csf_weight_total = 0.0_f64;

    for entry in &input.nist_csf_scores {
        validate_bounded_score(
            &format!("nist_csf.{}", entry.function.as_str()),
            entry.tier,
            1.0,
            4.0,
        )?;
        validate_positive_weight(
            &format!("nist_csf.{}.weight", entry.function.as_str()),
            entry.weight,
        )?;
        if csf_per_function
            .insert(entry.function, round_two_decimals(entry.tier))
            .is_some()
        {
            return Err(GrcError::DuplicateFunction {
                framework: "NIST CSF 2.0",
                function: entry.function.as_str().to_string(),
            });
        }
        csf_weighted_sum += entry.tier * entry.weight;
        csf_weight_total += entry.weight;
    }

    let overall_samm_score =
        round_two_decimals((samm_weighted_sum / samm_weight_total).clamp(0.0, 3.0));
    let overall_csf_tier =
        round_two_decimals((csf_weighted_sum / csf_weight_total).clamp(1.0, 4.0));

    let samm_maturity_tier = classify_samm_tier(overall_samm_score).to_string();
    let csf_maturity_tier = classify_csf_tier(overall_csf_tier).to_string();
    let maturity_tier_label = format!("{samm_maturity_tier} / {csf_maturity_tier}");

    let mut gaps: Vec<(f64, MaturityGapRecommendation)> = Vec::new();
    for (&func, &score) in &samm_per_function {
        if score + f64::EPSILON < input.samm_target {
            let gap = round_two_decimals(input.samm_target - score);
            let norm_gap = gap / 3.0;
            gaps.push((
                norm_gap,
                MaturityGapRecommendation {
                    framework: "OWASP SAMM".to_string(),
                    function: func.display_name().to_string(),
                    current_score: score,
                    target_score: round_two_decimals(input.samm_target),
                    gap,
                    priority: gap_priority(norm_gap).to_string(),
                    recommendation: func.guidance().to_string(),
                },
            ));
        }
    }
    for (&func, &tier) in &csf_per_function {
        if tier + f64::EPSILON < input.csf_target {
            let gap = round_two_decimals(input.csf_target - tier);
            let norm_gap = gap / 3.0;
            gaps.push((
                norm_gap,
                MaturityGapRecommendation {
                    framework: "NIST CSF 2.0".to_string(),
                    function: func.display_name().to_string(),
                    current_score: tier,
                    target_score: round_two_decimals(input.csf_target),
                    gap,
                    priority: gap_priority(norm_gap).to_string(),
                    recommendation: func.guidance().to_string(),
                },
            ));
        }
    }

    gaps.sort_by(|(a_norm, a), (b_norm, b)| {
        b_norm
            .total_cmp(a_norm)
            .then_with(|| a.framework.cmp(&b.framework))
            .then_with(|| a.function.cmp(&b.function))
    });
    let gap_recommendations = gaps.into_iter().map(|(_, rec)| rec).collect();

    Ok(MaturityScorecard {
        organization: input.organization.trim().to_string(),
        assessment_date: input.assessment_date.trim().to_string(),
        samm_per_function,
        csf_per_function,
        overall_samm_score,
        overall_csf_tier,
        samm_maturity_tier,
        csf_maturity_tier,
        maturity_tier_label,
        gap_recommendations,
    })
}

fn classify_samm_tier(score: f64) -> &'static str {
    if score < 0.75 {
        "SAMM Level 0 (Implicit)"
    } else if score < 1.5 {
        "SAMM Level 1 (Initial)"
    } else if score < 2.5 {
        "SAMM Level 2 (Defined)"
    } else {
        "SAMM Level 3 (Optimized)"
    }
}

fn classify_csf_tier(tier: f64) -> &'static str {
    if tier < 1.75 {
        "CSF Tier 1 (Partial)"
    } else if tier < 2.5 {
        "CSF Tier 2 (Risk Informed)"
    } else if tier < 3.5 {
        "CSF Tier 3 (Repeatable)"
    } else {
        "CSF Tier 4 (Adaptive)"
    }
}

fn gap_priority(normalized_gap: f64) -> &'static str {
    if normalized_gap >= 0.50 {
        "critical"
    } else if normalized_gap >= 0.30 {
        "high"
    } else if normalized_gap >= 0.15 {
        "medium"
    } else {
        "low"
    }
}

// ============================================================================
// 4. Formal Retest Attestation Letter & Board-Ready Exports
// ============================================================================

/// Formal remediation retest outcome for a security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetestStatus {
    VerifiedFixed,
    PartiallyMitigated,
    StillOpen,
    AcceptedRisk,
}

impl RetestStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedFixed => "verified_fixed",
            Self::PartiallyMitigated => "partially_mitigated",
            Self::StillOpen => "still_open",
            Self::AcceptedRisk => "accepted_risk",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::VerifiedFixed => "Verified Fixed",
            Self::PartiallyMitigated => "Partially Mitigated",
            Self::StillOpen => "Still Open",
            Self::AcceptedRisk => "Accepted Risk",
        }
    }
}

impl fmt::Display for RetestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Finding remediation verification entry inside a [`RetestAttestationInput`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetestFindingRecord {
    pub finding_id: String,
    pub title: String,
    pub severity: String,
    pub original_status: String,
    pub retest_status: RetestStatus,
    pub verification_evidence_digest: String,
}

/// Input specification for building a formal retest attestation letter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetestAttestationInput {
    pub engagement_name: String,
    pub client_org: String,
    pub assessor_org: String,
    pub scope_summary: String,
    pub original_test_date: String,
    pub retest_date: String,
    pub findings: Vec<RetestFindingRecord>,
}

/// Secret-redacted, tamper-evident formal retest attestation artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetestAttestation {
    pub engagement_name: String,
    pub client_org: String,
    pub assessor_org: String,
    pub scope_summary: String,
    pub original_test_date: String,
    pub retest_date: String,
    pub findings: Vec<RetestFindingRecord>,
    pub total_findings: usize,
    pub verified_fixed_count: usize,
    pub partially_mitigated_count: usize,
    pub still_open_count: usize,
    pub accepted_risk_count: usize,
    pub redaction_count: usize,
    pub attestation_digest_blake3: String,
}

/// Scrub secrets and PII through [`ExportRedactionGate`] plus email/API-key patterns,
/// returning `(redacted_text, substitution_count)`.
#[must_use]
pub fn redact_grc_text(input: &str) -> (String, usize) {
    if input.is_empty() {
        return (String::new(), 0);
    }
    let (after_gate, gate_count) = ExportRedactionGate::new().redact(input);
    let (after_privacy, privacy_count) = redact_privacy_text(&after_gate);
    (after_privacy, gate_count + privacy_count)
}

/// Build a secret-redacted formal [`RetestAttestation`] with a deterministic domain-separated
/// BLAKE3 digest (`RETEST_ATTESTATION_DOMAIN`).
pub fn build_retest_attestation(
    input: &RetestAttestationInput,
) -> Result<RetestAttestation, GrcError> {
    validate_non_empty_field("engagement_name", &input.engagement_name)?;
    validate_non_empty_field("client_org", &input.client_org)?;
    validate_non_empty_field("assessor_org", &input.assessor_org)?;
    validate_non_empty_field("scope_summary", &input.scope_summary)?;
    validate_non_empty_field("original_test_date", &input.original_test_date)?;
    validate_non_empty_field("retest_date", &input.retest_date)?;

    if input.findings.len() > MAX_GRC_FINDINGS {
        return Err(GrcError::LimitExceeded {
            kind: "findings",
            count: input.findings.len(),
            max: MAX_GRC_FINDINGS,
        });
    }

    let mut redaction_count = 0usize;
    let mut scrub = |raw: &str| -> Result<String, GrcError> {
        let (clean, c) = redact_grc_text(raw.trim());
        redaction_count += c;
        verify_no_sensitive_leaks(&clean)?;
        Ok(clean)
    };

    let engagement_name = scrub(&input.engagement_name)?;
    let client_org = scrub(&input.client_org)?;
    let assessor_org = scrub(&input.assessor_org)?;
    let scope_summary = scrub(&input.scope_summary)?;
    let original_test_date = scrub(&input.original_test_date)?;
    let retest_date = scrub(&input.retest_date)?;

    let mut findings = Vec::with_capacity(input.findings.len());
    let mut verified_fixed_count = 0usize;
    let mut partially_mitigated_count = 0usize;
    let mut still_open_count = 0usize;
    let mut accepted_risk_count = 0usize;

    for f in &input.findings {
        validate_non_empty_field("finding.finding_id", &f.finding_id)?;
        validate_non_empty_field("finding.title", &f.title)?;
        validate_non_empty_field("finding.severity", &f.severity)?;
        validate_non_empty_field("finding.original_status", &f.original_status)?;
        validate_non_empty_field(
            "finding.verification_evidence_digest",
            &f.verification_evidence_digest,
        )?;

        match f.retest_status {
            RetestStatus::VerifiedFixed => verified_fixed_count += 1,
            RetestStatus::PartiallyMitigated => partially_mitigated_count += 1,
            RetestStatus::StillOpen => still_open_count += 1,
            RetestStatus::AcceptedRisk => accepted_risk_count += 1,
        }

        findings.push(RetestFindingRecord {
            finding_id: scrub(&f.finding_id)?,
            title: scrub(&f.title)?,
            severity: scrub(&f.severity)?,
            original_status: scrub(&f.original_status)?,
            retest_status: f.retest_status,
            verification_evidence_digest: scrub(&f.verification_evidence_digest)?,
        });
    }

    let total_findings = findings.len();
    let attestation_digest_blake3 = compute_retest_attestation_digest(
        &engagement_name,
        &client_org,
        &assessor_org,
        &scope_summary,
        &original_test_date,
        &retest_date,
        &findings,
    );

    Ok(RetestAttestation {
        engagement_name,
        client_org,
        assessor_org,
        scope_summary,
        original_test_date,
        retest_date,
        findings,
        total_findings,
        verified_fixed_count,
        partially_mitigated_count,
        still_open_count,
        accepted_risk_count,
        redaction_count,
        attestation_digest_blake3,
    })
}

/// Compute the deterministic domain-separated BLAKE3 digest for a retest attestation.
#[must_use]
pub fn compute_retest_attestation_digest(
    engagement_name: &str,
    client_org: &str,
    assessor_org: &str,
    scope_summary: &str,
    original_test_date: &str,
    retest_date: &str,
    findings: &[RetestFindingRecord],
) -> String {
    let mut hasher = blake3::Hasher::new();
    update_len_prefixed(&mut hasher, RETEST_ATTESTATION_DOMAIN.as_bytes());
    update_len_prefixed(&mut hasher, engagement_name.as_bytes());
    update_len_prefixed(&mut hasher, client_org.as_bytes());
    update_len_prefixed(&mut hasher, assessor_org.as_bytes());
    update_len_prefixed(&mut hasher, scope_summary.as_bytes());
    update_len_prefixed(&mut hasher, original_test_date.as_bytes());
    update_len_prefixed(&mut hasher, retest_date.as_bytes());
    hasher.update(&(findings.len() as u64).to_le_bytes());
    for f in findings {
        update_len_prefixed(&mut hasher, f.finding_id.as_bytes());
        update_len_prefixed(&mut hasher, f.title.as_bytes());
        update_len_prefixed(&mut hasher, f.severity.as_bytes());
        update_len_prefixed(&mut hasher, f.original_status.as_bytes());
        update_len_prefixed(&mut hasher, f.retest_status.as_str().as_bytes());
        update_len_prefixed(&mut hasher, f.verification_evidence_digest.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Render a formal retest attestation letter in Markdown with mandatory secret/PII redaction.
pub fn render_retest_attestation_markdown(
    attestation: &RetestAttestation,
) -> Result<String, GrcError> {
    let engagement = sanitize_markdown_cell(&redact_grc_text(&attestation.engagement_name).0);
    let client = sanitize_markdown_cell(&redact_grc_text(&attestation.client_org).0);
    let assessor = sanitize_markdown_cell(&redact_grc_text(&attestation.assessor_org).0);
    let scope = sanitize_markdown_cell(&redact_grc_text(&attestation.scope_summary).0);
    let orig_date = sanitize_markdown_cell(&redact_grc_text(&attestation.original_test_date).0);
    let retest_date = sanitize_markdown_cell(&redact_grc_text(&attestation.retest_date).0);
    let digest = sanitize_markdown_cell(&redact_grc_text(&attestation.attestation_digest_blake3).0);

    let mut out = String::new();
    out.push_str("# Formal Security Retest Attestation Letter\n\n");
    out.push_str(&format!("- **Engagement:** {engagement}\n"));
    out.push_str(&format!("- **Client Organization:** {client}\n"));
    out.push_str(&format!("- **Assessor Organization:** {assessor}\n"));
    out.push_str(&format!("- **Original Assessment Date:** {orig_date}\n"));
    out.push_str(&format!("- **Retest Completion Date:** {retest_date}\n"));
    out.push_str(&format!("- **Scope Summary:** {scope}\n"));
    out.push_str(&format!(
        "- **Attestation Digest (BLAKE3, `{RETEST_ATTESTATION_DOMAIN}`):** `{digest}`\n\n"
    ));

    out.push_str("## Remediation Verification Summary\n\n");
    out.push_str(&format!(
        "- **Total Retested Findings:** {}\n",
        attestation.total_findings
    ));
    out.push_str(&format!(
        "- **Verified Fixed:** {}\n",
        attestation.verified_fixed_count
    ));
    out.push_str(&format!(
        "- **Partially Mitigated:** {}\n",
        attestation.partially_mitigated_count
    ));
    out.push_str(&format!(
        "- **Still Open:** {}\n",
        attestation.still_open_count
    ));
    out.push_str(&format!(
        "- **Accepted Risk:** {}\n\n",
        attestation.accepted_risk_count
    ));

    out.push_str("## Retested Findings Register\n\n");
    if attestation.findings.is_empty() {
        out.push_str("_No findings were included in this retest scope._\n");
    } else {
        out.push_str(
            "| Finding ID | Title | Severity | Original Status | Retest Outcome | Verification Digest |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for f in &attestation.findings {
            let (fid, _) = redact_grc_text(&f.finding_id);
            let (title, _) = redact_grc_text(&f.title);
            let (sev, _) = redact_grc_text(&f.severity);
            let (orig, _) = redact_grc_text(&f.original_status);
            let (ev_digest, _) = redact_grc_text(&f.verification_evidence_digest);
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | `{}` |\n",
                sanitize_markdown_cell(&fid),
                sanitize_markdown_cell(&title),
                sanitize_markdown_cell(&sev),
                sanitize_markdown_cell(&orig),
                f.retest_status.label(),
                sanitize_markdown_cell(&ev_digest),
            ));
        }
    }

    let (final_md, _) = redact_grc_text(&out);
    verify_no_sensitive_leaks(&final_md)?;
    Ok(final_md)
}

/// Render a standalone, XSS-safe, secret-redacted HTML formal retest attestation letter.
pub fn render_retest_attestation_html(attestation: &RetestAttestation) -> Result<String, GrcError> {
    let clean_html = |raw: &str| -> Result<String, GrcError> {
        let (redacted, _) = redact_grc_text(raw);
        verify_no_sensitive_leaks(&redacted)?;
        Ok(escape_html(&redacted))
    };

    let engagement = clean_html(&attestation.engagement_name)?;
    let client = clean_html(&attestation.client_org)?;
    let assessor = clean_html(&attestation.assessor_org)?;
    let scope = clean_html(&attestation.scope_summary)?;
    let orig_date = clean_html(&attestation.original_test_date)?;
    let retest_date = clean_html(&attestation.retest_date)?;
    let digest = clean_html(&attestation.attestation_digest_blake3)?;

    let mut rows = String::new();
    for f in &attestation.findings {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
            clean_html(&f.finding_id)?,
            clean_html(&f.title)?,
            clean_html(&f.severity)?,
            clean_html(&f.original_status)?,
            escape_html(f.retest_status.label()),
            clean_html(&f.verification_evidence_digest)?,
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"6\">No findings included in this retest scope.</td></tr>");
    }

    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>Formal Security Retest Attestation — {engagement}</title>\
<style>\
body{{font-family:system-ui,-apple-system,sans-serif;color:#111827;background:#f9fafb;margin:0;padding:32px;line-height:1.5}}\
main{{max-width:960px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;padding:32px}}\
h1,h2{{margin-top:0;color:#0f172a}}\
.meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:16px 0 24px}}\
.card{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px}}\
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:16px 0 24px}}\
table{{width:100%;border-collapse:collapse;margin-top:12px}}\
th,td{{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;font-size:13px}}\
th{{background:#f1f5f9}}\
code{{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px;word-break:break-all}}\
</style></head><body><main>\
<h1>Formal Security Retest Attestation Letter</h1>\
<section class=\"meta\">\
<div class=\"card\"><strong>Engagement</strong><div>{engagement}</div></div>\
<div class=\"card\"><strong>Client</strong><div>{client}</div></div>\
<div class=\"card\"><strong>Assessor</strong><div>{assessor}</div></div>\
<div class=\"card\"><strong>Original Test Date</strong><div>{orig_date}</div></div>\
<div class=\"card\"><strong>Retest Date</strong><div>{retest_date}</div></div>\
</section>\
<p><strong>Scope Summary:</strong> {scope}</p>\
<section class=\"kpis\">\
<div class=\"card\"><strong>Total</strong><div>{}</div></div>\
<div class=\"card\"><strong>Verified Fixed</strong><div>{}</div></div>\
<div class=\"card\"><strong>Partially Mitigated</strong><div>{}</div></div>\
<div class=\"card\"><strong>Still Open</strong><div>{}</div></div>\
<div class=\"card\"><strong>Accepted Risk</strong><div>{}</div></div>\
</section>\
<h2>Retested Findings</h2>\
<table><thead><tr><th>Finding ID</th><th>Title</th><th>Severity</th><th>Original Status</th><th>Retest Outcome</th><th>Evidence Digest</th></tr></thead>\
<tbody>{rows}</tbody></table>\
<p style=\"margin-top:24px\"><strong>Attestation Digest (BLAKE3):</strong> <code>{digest}</code></p>\
</main></body></html>",
        attestation.total_findings,
        attestation.verified_fixed_count,
        attestation.partially_mitigated_count,
        attestation.still_open_count,
        attestation.accepted_risk_count,
    );

    verify_no_sensitive_leaks(&html)?;
    Ok(html)
}

/// Render a standalone, board-ready, XSS-safe, secret-redacted HTML GRC executive report
/// combining compliance posture, OWASP SAMM / NIST CSF 2.0 maturity, and TPRM evidence readiness.
pub fn render_grc_board_report_html(
    snapshot: &ComplianceSnapshot,
    scorecard: &MaturityScorecard,
    tprm: &TprmQuestionnaireReport,
) -> Result<String, GrcError> {
    let clean_html = |raw: &str| -> Result<String, GrcError> {
        let (redacted, _) = redact_grc_text(raw);
        verify_no_sensitive_leaks(&redacted)?;
        Ok(escape_html(&redacted))
    };

    let org = clean_html(&scorecard.organization)?;
    let assessment_date = clean_html(&scorecard.assessment_date)?;
    let snapshot_id = clean_html(&snapshot.snapshot_id)?;
    let captured_at = clean_html(&snapshot.captured_at)?;
    let framework_name = escape_html(snapshot.framework.display_name());
    let maturity_label = clean_html(&scorecard.maturity_tier_label)?;
    let pass_rate = snapshot.pass_rate();

    let mut control_rows = String::new();
    for ctrl in &snapshot.controls {
        control_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            clean_html(&ctrl.control_id)?,
            clean_html(&ctrl.title)?,
            escape_html(ctrl.status.label()),
            clean_html(&ctrl.owner)?,
            clean_html(&ctrl.notes)?,
        ));
    }
    if control_rows.is_empty() {
        control_rows.push_str("<tr><td colspan=\"5\">No compliance controls recorded.</td></tr>");
    }

    let mut samm_rows = String::new();
    for (func, score) in &scorecard.samm_per_function {
        samm_rows.push_str(&format!(
            "<tr><td>{}</td><td>{score:.2} / 3.00</td></tr>",
            escape_html(func.display_name()),
        ));
    }

    let mut csf_rows = String::new();
    for (func, tier) in &scorecard.csf_per_function {
        csf_rows.push_str(&format!(
            "<tr><td>{}</td><td>Tier {tier:.2} / 4.00</td></tr>",
            escape_html(func.display_name()),
        ));
    }

    let mut gap_rows = String::new();
    for gap in &scorecard.gap_recommendations {
        gap_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td><td>{}</td><td>{}</td></tr>",
            clean_html(&gap.framework)?,
            clean_html(&gap.function)?,
            gap.current_score,
            gap.target_score,
            gap.gap,
            clean_html(&gap.priority)?,
            clean_html(&gap.recommendation)?,
        ));
    }
    if gap_rows.is_empty() {
        gap_rows.push_str("<tr><td colspan=\"7\">All scored functions meet or exceed target maturity thresholds.</td></tr>");
    }

    let mut tprm_rows = String::new();
    for ans in &tprm.answers {
        tprm_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            clean_html(&ans.question_id)?,
            clean_html(&ans.prompt)?,
            escape_html(ans.status.label()),
            clean_html(&ans.draft_response)?,
        ));
    }
    if tprm_rows.is_empty() {
        tprm_rows
            .push_str("<tr><td colspan=\"4\">No TPRM questionnaire entries recorded.</td></tr>");
    }

    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>Board Security &amp; GRC Posture Report — {org}</title>\
<style>\
body{{font-family:system-ui,-apple-system,sans-serif;color:#111827;background:#f8fafc;margin:0;padding:32px;line-height:1.5}}\
main{{max-width:1080px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:32px}}\
h1,h2,h3{{color:#0f172a}}\
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:16px 0 24px}}\
.card{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px}}\
.split{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}}\
table{{width:100%;border-collapse:collapse;margin:12px 0 24px}}\
th,td{{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;font-size:13px;vertical-align:top}}\
th{{background:#f1f5f9}}\
</style></head><body><main>\
<h1>Board Security &amp; GRC Posture Report</h1>\
<p><strong>Organization:</strong> {org} | <strong>Assessment Date:</strong> {assessment_date} | <strong>Framework:</strong> {framework_name} (Snapshot <code>{snapshot_id}</code>, {captured_at})</p>\
<section class=\"kpis\">\
<div class=\"card\"><strong>Compliance Pass Rate</strong><div>{pass_rate:.2}%</div></div>\
<div class=\"card\"><strong>OWASP SAMM Score</strong><div>{:.2} / 3.00</div></div>\
<div class=\"card\"><strong>NIST CSF 2.0 Tier</strong><div>{:.2} / 4.00</div></div>\
<div class=\"card\"><strong>Maturity Tier</strong><div>{maturity_label}</div></div>\
<div class=\"card\"><strong>TPRM Evidenced</strong><div>{} / {} ({} not evidenced)</div></div>\
</section>\
<h2>1. Compliance Control Posture ({framework_name})</h2>\
<table><thead><tr><th>Control ID</th><th>Title</th><th>Status</th><th>Owner</th><th>Notes</th></tr></thead>\
<tbody>{control_rows}</tbody></table>\
<h2>2. OWASP SAMM &amp; NIST CSF 2.0 Maturity Scorecard</h2>\
<div class=\"split\">\
<div><h3>OWASP SAMM Functions</h3><table><thead><tr><th>Function</th><th>Score</th></tr></thead><tbody>{samm_rows}</tbody></table></div>\
<div><h3>NIST CSF 2.0 Functions</h3><table><thead><tr><th>Function</th><th>Tier</th></tr></thead><tbody>{csf_rows}</tbody></table></div>\
</div>\
<h3>Prioritized Maturity Gaps</h3>\
<table><thead><tr><th>Framework</th><th>Function</th><th>Current</th><th>Target</th><th>Gap</th><th>Priority</th><th>Recommendation</th></tr></thead>\
<tbody>{gap_rows}</tbody></table>\
<h2>3. Evidence-Backed TPRM Questionnaire Readiness</h2>\
<table><thead><tr><th>ID</th><th>Question</th><th>Status</th><th>Evidence-Backed Draft Response</th></tr></thead>\
<tbody>{tprm_rows}</tbody></table>\
</main></body></html>",
        scorecard.overall_samm_score,
        scorecard.overall_csf_tier,
        tprm.evidenced_count,
        tprm.total_questions,
        tprm.not_evidenced_count,
    );

    verify_no_sensitive_leaks(&html)?;
    Ok(html)
}

// ============================================================================
// Internal helpers
// ============================================================================

fn validate_non_empty_field(field: &'static str, value: &str) -> Result<(), GrcError> {
    if value.trim().is_empty() {
        return Err(GrcError::EmptyField { field });
    }
    if value.len() > MAX_GRC_FIELD_BYTES {
        return Err(GrcError::FieldTooLong {
            field,
            len: value.len(),
            max: MAX_GRC_FIELD_BYTES,
        });
    }
    Ok(())
}

fn validate_bounded_score(metric: &str, value: f64, min: f64, max: f64) -> Result<(), GrcError> {
    if !value.is_finite() || value < min || value > max {
        return Err(GrcError::InvalidScore {
            metric: metric.to_string(),
            value,
            min,
            max,
        });
    }
    Ok(())
}

fn validate_positive_weight(metric: &str, weight: f64) -> Result<(), GrcError> {
    if !weight.is_finite() || weight <= 0.0 || weight > 1_000.0 {
        return Err(GrcError::InvalidScore {
            metric: metric.to_string(),
            value: weight,
            min: f64::MIN_POSITIVE,
            max: 1_000.0,
        });
    }
    Ok(())
}

fn verify_no_sensitive_leaks(text: &str) -> Result<(), GrcError> {
    assert_no_raw_pii_or_secrets(text).map_err(|err| match err {
        PrivacyExportError::UnredactedSensitiveData { category } => {
            GrcError::UnredactedSensitiveData { category }
        }
        other => GrcError::UnredactedSensitiveData {
            category: other.to_string(),
        },
    })
}

fn normalize_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn dedup_non_empty(items: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn join_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_string()
    } else {
        items.join(", ")
    }
}

fn short_digest(digest: &str) -> &str {
    let trimmed = digest.trim();
    if trimmed.len() <= 16 {
        return trimmed;
    }
    let mut end = 16;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    &trimmed[..end]
}

fn round_two_decimals(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn is_valid_blake3_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = bytes.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_snapshot_baseline() -> ComplianceSnapshot {
        ComplianceSnapshot {
            snapshot_id: "snap-2026-q1".to_string(),
            framework: ComplianceFramework::Soc2,
            captured_at: "2026-01-15".to_string(),
            controls: vec![
                ControlRecord {
                    control_id: "CC6.1".to_string(),
                    title: "Logical Access Controls".to_string(),
                    status: ControlStatus::Pass,
                    owner: "IAM Team".to_string(),
                    evidence_ids: vec!["EV-001".to_string()],
                    notes: "MFA enforced".to_string(),
                },
                ControlRecord {
                    control_id: "CC6.7".to_string(),
                    title: "Encryption in Transit".to_string(),
                    status: ControlStatus::Fail,
                    owner: "Platform".to_string(),
                    evidence_ids: Vec::new(),
                    notes: "Legacy TLS 1.1 listener open".to_string(),
                },
                ControlRecord {
                    control_id: "CC7.2".to_string(),
                    title: "Anomaly Monitoring".to_string(),
                    status: ControlStatus::Pass,
                    owner: "SOC".to_string(),
                    evidence_ids: vec!["EV-002".to_string()],
                    notes: "Alerting verified".to_string(),
                },
                ControlRecord {
                    control_id: "CC8.1".to_string(),
                    title: "Legacy Change Control".to_string(),
                    status: ControlStatus::Partial,
                    owner: "Release Eng".to_string(),
                    evidence_ids: Vec::new(),
                    notes: "Manual sign-off".to_string(),
                },
            ],
        }
    }

    fn sample_snapshot_current() -> ComplianceSnapshot {
        ComplianceSnapshot {
            snapshot_id: "snap-2026-q2".to_string(),
            framework: ComplianceFramework::Soc2,
            captured_at: "2026-04-15".to_string(),
            controls: vec![
                ControlRecord {
                    control_id: "CC6.1".to_string(),
                    title: "Logical Access Controls".to_string(),
                    status: ControlStatus::Fail,
                    owner: "IAM Team".to_string(),
                    evidence_ids: Vec::new(),
                    notes: "MFA bypass found on staging SSO".to_string(),
                },
                ControlRecord {
                    control_id: "CC6.7".to_string(),
                    title: "Encryption in Transit".to_string(),
                    status: ControlStatus::Pass,
                    owner: "Platform".to_string(),
                    evidence_ids: vec!["EV-009".to_string()],
                    notes: "TLS 1.3 enforced everywhere".to_string(),
                },
                ControlRecord {
                    control_id: "CC7.2".to_string(),
                    title: "Anomaly Monitoring".to_string(),
                    status: ControlStatus::Pass,
                    owner: "SOC".to_string(),
                    evidence_ids: vec!["EV-002".to_string()],
                    notes: "Unchanged".to_string(),
                },
                ControlRecord {
                    control_id: "CC9.2".to_string(),
                    title: "Vendor Risk Management".to_string(),
                    status: ControlStatus::Pass,
                    owner: "GRC".to_string(),
                    evidence_ids: vec!["EV-010".to_string()],
                    notes: "Newly scoped control".to_string(),
                },
            ],
        }
    }

    #[test]
    fn compliance_snapshot_diff_detects_regressions_improvements_added_removed_and_delta()
    -> TestResult {
        let base = sample_snapshot_baseline();
        let curr = sample_snapshot_current();
        let report = diff_compliance_snapshots(&base, &curr)?;

        assert_eq!(report.framework, ComplianceFramework::Soc2);
        assert_eq!(report.baseline_pass_rate, 50.0);
        assert_eq!(report.current_pass_rate, 75.0);
        assert_eq!(report.pass_rate_delta, 25.0);
        assert_eq!(report.unchanged_count, 1);

        assert_eq!(report.regressions.len(), 1);
        assert_eq!(report.regressions[0].control_id, "CC6.1");
        assert_eq!(
            report.regressions[0].drift_kind,
            ControlDriftKind::Regressed
        );

        assert_eq!(report.improvements.len(), 1);
        assert_eq!(report.improvements[0].control_id, "CC6.7");
        assert_eq!(
            report.improvements[0].drift_kind,
            ControlDriftKind::Improved
        );

        assert_eq!(report.added_controls.len(), 1);
        assert_eq!(report.added_controls[0].control_id, "CC9.2");

        assert_eq!(report.removed_controls.len(), 1);
        assert_eq!(report.removed_controls[0].control_id, "CC8.1");

        // Mismatched frameworks fail closed
        let mut wrong_fw = curr;
        wrong_fw.framework = ComplianceFramework::Iso27001;
        assert!(matches!(
            diff_compliance_snapshots(&base, &wrong_fw),
            Err(GrcError::FrameworkMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn tprm_drafter_enforces_strict_not_evidenced_honesty_and_evidence_matching() -> TestResult {
        let evidence = vec![
            VerifiedEvidenceRecord {
                id: "EV-TLS-01".to_string(),
                title: "TLS 1.3 Cipher Audit".to_string(),
                control_ids: vec!["CC6.7".to_string()],
                tags: vec!["tls".to_string(), "encryption".to_string()],
                blake3_digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                verified_at: "2026-04-01".to_string(),
                summary: "All public endpoints require TLS 1.3 with AEAD ciphers.".to_string(),
            },
            // Unverified record (empty blake3_digest) MUST be ignored!
            VerifiedEvidenceRecord {
                id: "EV-UNVERIFIED".to_string(),
                title: "Unverified Claim".to_string(),
                control_ids: vec!["CC9.9".to_string()],
                tags: vec!["dr_test".to_string()],
                blake3_digest: String::new(),
                verified_at: "2026-04-02".to_string(),
                summary: "Should never be cited".to_string(),
            },
        ];

        let questions = vec![
            QuestionnaireQuestion {
                id: "Q-1".to_string(),
                prompt: "Is data in transit encrypted with modern TLS?".to_string(),
                required_control_ids: vec!["CC6.7".to_string()],
                required_tags: vec!["tls".to_string()],
            },
            QuestionnaireQuestion {
                id: "Q-2".to_string(),
                prompt: "Are TLS and KMS key rotation both verified?".to_string(),
                required_control_ids: vec!["CC6.7".to_string(), "CC6.8".to_string()],
                required_tags: vec!["tls".to_string(), "kms_rotation".to_string()],
            },
            QuestionnaireQuestion {
                id: "Q-3".to_string(),
                prompt: "Do you perform annual disaster recovery failover tests?".to_string(),
                required_control_ids: vec!["CC9.9".to_string()],
                required_tags: vec!["dr_test".to_string()],
            },
        ];

        let report = draft_tprm_questionnaire(&questions, &evidence)?;
        assert_eq!(report.total_questions, 3);
        assert_eq!(report.evidenced_count, 1);
        assert_eq!(report.partially_evidenced_count, 1);
        assert_eq!(report.not_evidenced_count, 1);

        assert_eq!(
            report.answers[0].status,
            QuestionnaireAnswerStatus::Evidenced
        );
        assert_eq!(report.answers[0].matched_evidence_ids, vec!["EV-TLS-01"]);

        assert_eq!(
            report.answers[1].status,
            QuestionnaireAnswerStatus::PartiallyEvidenced
        );
        assert_eq!(report.answers[1].missing_control_ids, vec!["CC6.8"]);
        assert_eq!(report.answers[1].missing_tags, vec!["kms_rotation"]);

        // Q-3 has no verified evidence (unverified record with empty digest was ignored)
        assert_eq!(
            report.answers[2].status,
            QuestionnaireAnswerStatus::NotEvidenced
        );
        assert!(report.answers[2].matched_evidence_ids.is_empty());
        assert!(
            report.answers[2]
                .draft_response
                .to_ascii_lowercase()
                .contains("no verified workspace evidence exists")
        );
        assert!(!report.answers[2].draft_response.contains("EV-UNVERIFIED"));
        Ok(())
    }

    #[test]
    fn maturity_scorecard_computes_weighted_samm_and_csf_scores_and_rejects_invalid_bounds()
    -> TestResult {
        let input = MaturityScorecardInput {
            organization: "Acme Corp".to_string(),
            assessment_date: "2026-04-15".to_string(),
            samm_scores: vec![
                SammFunctionScore {
                    function: SammFunction::Governance,
                    score: 2.5,
                    weight: 2.0,
                },
                SammFunctionScore {
                    function: SammFunction::Design,
                    score: 1.5,
                    weight: 1.0,
                },
                SammFunctionScore {
                    function: SammFunction::Implementation,
                    score: 2.0,
                    weight: 1.0,
                },
                SammFunctionScore {
                    function: SammFunction::Verification,
                    score: 0.5,
                    weight: 1.0,
                },
                SammFunctionScore {
                    function: SammFunction::Operations,
                    score: 2.0,
                    weight: 1.0,
                },
            ],
            nist_csf_scores: vec![
                NistCsfFunctionScore {
                    function: NistCsfFunction::Govern,
                    tier: 3.0,
                    weight: 1.0,
                },
                NistCsfFunctionScore {
                    function: NistCsfFunction::Identify,
                    tier: 2.5,
                    weight: 1.0,
                },
                NistCsfFunctionScore {
                    function: NistCsfFunction::Protect,
                    tier: 3.5,
                    weight: 2.0,
                },
                NistCsfFunctionScore {
                    function: NistCsfFunction::Detect,
                    tier: 2.0,
                    weight: 1.0,
                },
                NistCsfFunctionScore {
                    function: NistCsfFunction::Respond,
                    tier: 1.5,
                    weight: 1.0,
                },
                NistCsfFunctionScore {
                    function: NistCsfFunction::Recover,
                    tier: 3.0,
                    weight: 1.0,
                },
            ],
            samm_target: 2.0,
            csf_target: 3.0,
        };

        let card = compute_maturity_scorecard(&input)?;
        // SAMM weighted sum = (2.5*2 + 1.5 + 2.0 + 0.5 + 2.0) / 6 = 11.0 / 6 = 1.83
        assert_eq!(card.overall_samm_score, 1.83);
        // CSF weighted sum = (3.0 + 2.5 + 3.5*2 + 2.0 + 1.5 + 3.0) / 7 = 19.0 / 7 = 2.71
        assert_eq!(card.overall_csf_tier, 2.71);
        assert_eq!(card.samm_maturity_tier, "SAMM Level 2 (Defined)");
        assert_eq!(card.csf_maturity_tier, "CSF Tier 3 (Repeatable)");

        // Largest gap first: Verification (gap 1.50) and Respond (gap 1.50), sorted by framework/function
        assert!(!card.gap_recommendations.is_empty());
        assert_eq!(card.gap_recommendations[0].gap, 1.5);
        assert_eq!(card.gap_recommendations[0].priority, "critical");

        // Out-of-bounds SAMM (> 3.0) and CSF (< 1.0) and NaN must be rejected
        let mut bad_samm = input.clone();
        bad_samm.samm_scores[0].score = 3.5;
        assert!(matches!(
            compute_maturity_scorecard(&bad_samm),
            Err(GrcError::InvalidScore { .. })
        ));

        let mut bad_csf = input.clone();
        bad_csf.nist_csf_scores[0].tier = 0.5;
        assert!(matches!(
            compute_maturity_scorecard(&bad_csf),
            Err(GrcError::InvalidScore { .. })
        ));

        let mut nan_score = input;
        nan_score.samm_scores[0].score = f64::NAN;
        assert!(matches!(
            compute_maturity_scorecard(&nan_score),
            Err(GrcError::InvalidScore { .. })
        ));
        Ok(())
    }

    #[test]
    fn retest_attestation_digest_is_deterministic_and_scrubs_secrets_and_xss() -> TestResult {
        let aws_key = ["AKIA", "9Z8Y7X6W5V4U3T2S"].concat();
        let gh_token = ["ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"].concat();
        let jwt = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .concat();
        let bearer = "Bearer super-secret-bearer-token-abcdef123456";
        let email = "ciso.contact@acme-client.example";
        let ssn = "123-45-6789";

        let input = RetestAttestationInput {
            engagement_name: "Q2 Web & API Retest <script>alert('xss')</script>".to_string(),
            client_org: format!("Acme Holdings ({email})"),
            assessor_org: "Penta Independent Assurance".to_string(),
            scope_summary: format!(
                "Verified remediation for token {aws_key} and {gh_token} & <img src=x onerror=alert(1)>"
            ),
            original_test_date: "2026-03-01".to_string(),
            retest_date: "2026-04-10".to_string(),
            findings: vec![
                RetestFindingRecord {
                    finding_id: "F-101".to_string(),
                    title: format!("Leaked JWT {jwt} & SSN {ssn}"),
                    severity: "critical".to_string(),
                    original_status: "open".to_string(),
                    retest_status: RetestStatus::VerifiedFixed,
                    verification_evidence_digest:
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            .to_string(),
                },
                RetestFindingRecord {
                    finding_id: "F-102".to_string(),
                    title: format!("Auth header reflection ({bearer})"),
                    severity: "high".to_string(),
                    original_status: "open".to_string(),
                    retest_status: RetestStatus::PartiallyMitigated,
                    verification_evidence_digest:
                        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                            .to_string(),
                },
            ],
        };

        let att1 = build_retest_attestation(&input)?;
        let att2 = build_retest_attestation(&input)?;

        // Determinism
        assert_eq!(
            att1.attestation_digest_blake3,
            att2.attestation_digest_blake3
        );
        assert_eq!(att1.attestation_digest_blake3.len(), 64);
        assert!(att1.redaction_count >= 5);
        assert_eq!(att1.total_findings, 2);
        assert_eq!(att1.verified_fixed_count, 1);
        assert_eq!(att1.partially_mitigated_count, 1);

        // Tamper sensitivity: altering retest status changes BLAKE3 digest
        let mut altered = input;
        altered.findings[1].retest_status = RetestStatus::StillOpen;
        let att3 = build_retest_attestation(&altered)?;
        assert_ne!(
            att1.attestation_digest_blake3,
            att3.attestation_digest_blake3
        );

        // Markdown export must never leak secrets/PII or emit unescaped HTML/XSS
        let md = render_retest_attestation_markdown(&att1)?;
        assert!(!md.contains("<script>"));
        assert!(!md.contains("<img "));
        for secret in [&aws_key, &gh_token, &jwt, bearer, email, ssn] {
            assert!(!md.contains(secret), "Markdown leaked secret: {secret}");
        }
        assert!(md.contains(&att1.attestation_digest_blake3));

        // HTML export must escape XSS AND never leak secrets/PII
        let html = render_retest_attestation_html(&att1)?;
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img "));
        assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
        for secret in [&aws_key, &gh_token, &jwt, bearer, email, ssn] {
            assert!(!html.contains(secret), "HTML leaked secret: {secret}");
        }

        // Board report HTML must also escape XSS and redact secrets
        let mut snap = sample_snapshot_current();
        snap.controls[0].notes = format!("<script>evil()</script> {aws_key} {email}");
        let scorecard = compute_maturity_scorecard(&MaturityScorecardInput {
            organization: "Acme \"Board\" & <Partners>".to_string(),
            assessment_date: "2026-04-15".to_string(),
            samm_scores: vec![SammFunctionScore {
                function: SammFunction::Governance,
                score: 2.0,
                weight: 1.0,
            }],
            nist_csf_scores: vec![NistCsfFunctionScore {
                function: NistCsfFunction::Govern,
                tier: 3.0,
                weight: 1.0,
            }],
            samm_target: 2.0,
            csf_target: 3.0,
        })?;
        let tprm = draft_tprm_questionnaire(
            &[QuestionnaireQuestion {
                id: "Q-XSS".to_string(),
                prompt: format!("<script>pwn()</script> Contact {email} with {ssn}"),
                required_control_ids: vec!["CC1.1".to_string()],
                required_tags: Vec::new(),
            }],
            &[],
        )?;

        let board_html = render_grc_board_report_html(&snap, &scorecard, &tprm)?;
        assert!(!board_html.contains("<script>"));
        assert!(board_html.contains("&lt;script&gt;evil()&lt;/script&gt;"));
        assert!(board_html.contains("Acme &quot;Board&quot; &amp; &lt;Partners&gt;"));
        assert!(!board_html.contains(&aws_key));
        assert!(!board_html.contains(email));
        assert!(!board_html.contains(ssn));

        Ok(())
    }

    #[test]
    fn tprm_drafter_rejects_uppercase_short_and_non_hex_blake3_digests_fail_closed() -> TestResult {
        let questions = vec![QuestionnaireQuestion {
            id: "Q-DIGEST".to_string(),
            prompt: "Is encryption verified?".to_string(),
            required_control_ids: vec!["CC6.7".to_string()],
            required_tags: vec!["tls".to_string()],
        }];

        let make_evidence = |id: &str, digest: String| {
            vec![VerifiedEvidenceRecord {
                id: id.to_string(),
                title: "Evidence".to_string(),
                control_ids: vec!["CC6.7".to_string()],
                tags: vec!["tls".to_string()],
                blake3_digest: digest,
                verified_at: "2026-04-01".to_string(),
                summary: "Summary".to_string(),
            }]
        };

        // Uppercase 64-char hex must fail closed.
        let uppercase = make_evidence("EV-UPPER", "A".repeat(64));
        assert_eq!(
            draft_tprm_questionnaire(&questions, &uppercase),
            Err(GrcError::InvalidDigest {
                evidence_id: "EV-UPPER".to_string(),
            })
        );

        // Short hex (< 64 chars) and overlong hex (> 64 chars) must fail closed.
        let short = make_evidence("EV-SHORT", "deadbeef".to_string());
        assert_eq!(
            draft_tprm_questionnaire(&questions, &short),
            Err(GrcError::InvalidDigest {
                evidence_id: "EV-SHORT".to_string(),
            })
        );
        let long = make_evidence("EV-LONG", "a".repeat(65));
        assert_eq!(
            draft_tprm_questionnaire(&questions, &long),
            Err(GrcError::InvalidDigest {
                evidence_id: "EV-LONG".to_string(),
            })
        );

        // Non-hex 64-char strings (including non-hex letters or whitespace padding) must fail closed.
        let non_hex = make_evidence("EV-NONHEX", "z".repeat(64));
        assert_eq!(
            draft_tprm_questionnaire(&questions, &non_hex),
            Err(GrcError::InvalidDigest {
                evidence_id: "EV-NONHEX".to_string(),
            })
        );
        let padded = make_evidence("EV-PAD", format!(" {}", "a".repeat(63)));
        assert_eq!(
            draft_tprm_questionnaire(&questions, &padded),
            Err(GrcError::InvalidDigest {
                evidence_id: "EV-PAD".to_string(),
            })
        );

        Ok(())
    }

    #[test]
    fn tprm_drafter_indexed_matching_preserves_deterministic_ascending_citation_order() -> TestResult
    {
        let evidence = vec![
            VerifiedEvidenceRecord {
                id: "EV-001".to_string(),
                title: "First".to_string(),
                control_ids: vec!["CC6.1".to_string()],
                tags: vec!["mfa".to_string()],
                blake3_digest: "1".repeat(64),
                verified_at: "2026-04-01".to_string(),
                summary: "First summary".to_string(),
            },
            VerifiedEvidenceRecord {
                id: "EV-002".to_string(),
                title: "Second".to_string(),
                control_ids: vec!["CC6.7".to_string()],
                tags: vec!["tls".to_string()],
                blake3_digest: "2".repeat(64),
                verified_at: "2026-04-02".to_string(),
                summary: "Second summary".to_string(),
            },
            VerifiedEvidenceRecord {
                id: "EV-003".to_string(),
                title: "Third".to_string(),
                control_ids: vec!["CC6.1".to_string(), "CC6.7".to_string()],
                tags: vec!["tls".to_string(), "mfa".to_string()],
                blake3_digest: "3".repeat(64),
                verified_at: "2026-04-03".to_string(),
                summary: "Third summary".to_string(),
            },
        ];
        // Request CC6.7 before CC6.1 and tls before mfa; citations must still be in ascending
        // evidence order [EV-001, EV-002, EV-003] without duplicates.
        let questions = vec![QuestionnaireQuestion {
            id: "Q-ORDER".to_string(),
            prompt: "Are TLS and MFA verified?".to_string(),
            required_control_ids: vec!["CC6.7".to_string(), "CC6.1".to_string()],
            required_tags: vec!["tls".to_string(), "mfa".to_string()],
        }];

        let report = draft_tprm_questionnaire(&questions, &evidence)?;
        assert_eq!(report.evidenced_count, 1);
        assert_eq!(
            report.answers[0].matched_evidence_ids,
            vec!["EV-001", "EV-002", "EV-003"]
        );
        assert_eq!(
            report.answers[0].evidence_digests,
            vec!["1".repeat(64), "2".repeat(64), "3".repeat(64)]
        );
        Ok(())
    }
}

//! Redacted Privacy Compliance Exports (`ROPA`, `DPIA`, Multi-Framework Regulatory Evidence Pack
//! JSON, and XSS-safe standalone HTML) with a mandatory built-in redaction gate.
//!
//! Supports `GDPR`, `CCPA/CPRA`, `HIPAA`, `ISO/IEC 27701`, and `EU AI Act` control mappings while
//! enforcing bounded input sizes and guaranteeing that raw credentials (`sk-`, `ghp_`, `AKIA...`,
//! `Bearer ...`, PEM private keys) and raw sensitive PII literals (US SSNs, raw email addresses,
//! Luhn-validated payment cards) are scrubbed before emission and verified absent prior to return.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::export::{ExportRedactionGate, ExportRedactor};
use crate::triage::{escape_html, sanitize_markdown_cell};

/// Canonical schema version for Penta redacted privacy compliance exports.
pub const PRIVACY_EXPORT_SCHEMA_VERSION: &str = "penta.privacy-export.v1";

/// Maximum ROPA processing activities accepted in a single privacy evidence pack.
pub const MAX_PRIVACY_ACTIVITIES: usize = 500;

/// Maximum DPIA/LINDDUN risk items accepted in a single privacy evidence pack.
pub const MAX_PRIVACY_RISKS: usize = 1_000;

/// Maximum byte length accepted for any single text field in a privacy evidence pack.
pub const MAX_FIELD_LEN: usize = 8_192;

/// Maximum items accepted in any nested string list (categories, recipients, safeguards, mitigations).
pub const MAX_LIST_ITEMS_PER_FIELD: usize = 200;

/// Maximum AI governance notes accepted in a single privacy evidence pack.
pub const MAX_AI_GOVERNANCE_NOTES: usize = 200;

/// Errors returned by privacy evidence pack validation, redaction verification, and export.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PrivacyExportError {
    #[error("required privacy export field '{field}' must not be empty")]
    EmptyField { field: &'static str },
    #[error("privacy export field '{field}' exceeds maximum length ({len} > {max} bytes)")]
    FieldTooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("too many ROPA processing activities ({count} > max {max})")]
    TooManyActivities { count: usize, max: usize },
    #[error("too many DPIA risk items ({count} > max {max})")]
    TooManyRisks { count: usize, max: usize },
    #[error("privacy export list '{field}' exceeds maximum item count ({count} > max {max})")]
    TooManyItems {
        field: &'static str,
        count: usize,
        max: usize,
    },
    #[error(
        "DPIA risk '{risk_id}' has out-of-range {field} rating {value} (expected integer 1..=5)"
    )]
    InvalidRiskRating {
        risk_id: String,
        field: &'static str,
        value: u8,
    },
    #[error("unredacted sensitive data detected in privacy export ({category})")]
    UnredactedSensitiveData { category: String },
    #[error("privacy export serialization failed: {0}")]
    Serialization(String),
}

/// Supported privacy and AI governance regulatory frameworks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyFramework {
    Gdpr,
    CcpaCpra,
    Hipaa,
    Iso27701,
    EuAiAct,
}

impl PrivacyFramework {
    /// Return all supported frameworks in canonical order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Gdpr,
            Self::CcpaCpra,
            Self::Hipaa,
            Self::Iso27701,
            Self::EuAiAct,
        ]
    }

    /// Stable machine-readable identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gdpr => "gdpr",
            Self::CcpaCpra => "ccpa_cpra",
            Self::Hipaa => "hipaa",
            Self::Iso27701 => "iso_27701",
            Self::EuAiAct => "eu_ai_act",
        }
    }

    /// Human-readable framework display label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Gdpr => "GDPR (EU 2016/679)",
            Self::CcpaCpra => "CCPA / CPRA",
            Self::Hipaa => "HIPAA Security & Privacy Rule",
            Self::Iso27701 => "ISO/IEC 27701",
            Self::EuAiAct => "EU AI Act",
        }
    }
}

impl fmt::Display for PrivacyFramework {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// LINDDUN privacy threat taxonomy categories for DPIA modeling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinddunCategory {
    Linking,
    Identifying,
    NonRepudiation,
    Detecting,
    DataDisclosure,
    Unawareness,
    NonCompliance,
}

impl LinddunCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linking => "linking",
            Self::Identifying => "identifying",
            Self::NonRepudiation => "non_repudiation",
            Self::Detecting => "detecting",
            Self::DataDisclosure => "data_disclosure",
            Self::Unawareness => "unawareness",
            Self::NonCompliance => "non_compliance",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Linking => "Linking (L)",
            Self::Identifying => "Identifying (I)",
            Self::NonRepudiation => "Non-Repudiation (N)",
            Self::Detecting => "Detecting (D)",
            Self::DataDisclosure => "Data Disclosure (D)",
            Self::Unawareness => "Unawareness & Unintervenability (U)",
            Self::NonCompliance => "Non-Compliance (N)",
        }
    }
}

impl fmt::Display for LinddunCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Qualitative risk tier for inherent and residual DPIA risk ratings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyRiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl PrivacyRiskLevel {
    /// Map a `1..=25` likelihood-by-impact score into a qualitative risk tier.
    #[must_use]
    pub const fn from_score(score: u8) -> Self {
        match score {
            0..=4 => Self::Low,
            5..=11 => Self::Medium,
            12..=19 => Self::High,
            _ => Self::Critical,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

impl fmt::Display for PrivacyRiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// GDPR Article 30 Record of Processing Activities (ROPA) entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopaActivity {
    pub activity_name: String,
    pub controller_or_processor: String,
    pub purpose: String,
    pub legal_basis: String,
    #[serde(default)]
    pub data_subject_categories: Vec<String>,
    #[serde(default)]
    pub pii_categories: Vec<String>,
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default)]
    pub cross_border_transfers: Vec<String>,
    pub retention_period: String,
    #[serde(default)]
    pub technical_safeguards: Vec<String>,
}

/// GDPR Article 35 / LINDDUN Data Protection Impact Assessment (DPIA) risk item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpiaRiskItem {
    pub id: String,
    pub linddun_category: LinddunCategory,
    pub title: String,
    /// Likelihood rating (`1..=5`).
    pub likelihood: u8,
    /// Impact rating (`1..=5`).
    pub impact: u8,
    #[serde(default)]
    pub mitigations: Vec<String>,
    pub residual_risk: PrivacyRiskLevel,
}

impl DpiaRiskItem {
    /// Inherent risk score (`likelihood * impact`, bounded in `1..=25` for valid items).
    #[must_use]
    pub const fn inherent_score(&self) -> u8 {
        self.likelihood.saturating_mul(self.impact)
    }

    /// Qualitative inherent risk tier derived from [`Self::inherent_score`].
    #[must_use]
    pub const fn inherent_level(&self) -> PrivacyRiskLevel {
        PrivacyRiskLevel::from_score(self.inherent_score())
    }
}

/// Aggregated Data Subject Access & Erasure Request (DSAR) audit summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarSummary {
    pub total_requests: u32,
    pub completed_within_sla: u32,
    pub pending_requests: u32,
    pub verified_erasure_count: u32,
    pub failed_erasure_count: u32,
    #[serde(default)]
    pub notes: String,
}

/// Structured privacy audit input for generating redacted ROPA, DPIA, regulatory JSON, and HTML packs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyEvidencePackInput {
    pub organization: String,
    pub workspace: String,
    #[serde(default)]
    pub frameworks: Vec<PrivacyFramework>,
    #[serde(default)]
    pub ropa_activities: Vec<RopaActivity>,
    #[serde(default)]
    pub dpia_risks: Vec<DpiaRiskItem>,
    #[serde(default)]
    pub dsar_summary: DsarSummary,
    #[serde(default)]
    pub shadow_pii_count: usize,
    #[serde(default)]
    pub ai_governance_notes: Vec<String>,
}

/// Output representation format for a [`RedactedPrivacyExport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyExportFormat {
    Markdown,
    Json,
    Html,
}

impl PrivacyExportFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Json => "json",
            Self::Html => "html",
        }
    }
}

/// One framework-specific regulatory control mapping entry in the evidence pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegulatoryControlMapping {
    pub framework: PrivacyFramework,
    pub citation: String,
    pub control_title: String,
    pub status: String,
    pub evidence_summary: String,
}

/// Redacted, verified privacy export artifact with deterministic integrity metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedPrivacyExport {
    pub format: PrivacyExportFormat,
    pub schema_version: String,
    pub content: String,
    pub content_blake3: String,
    pub redaction_count: usize,
    pub frameworks_covered: Vec<PrivacyFramework>,
}

/// Scrub raw credentials (`sk-`, `ghp_`, `AKIA...`, `Bearer ...`, PEM private keys, JWTs, etc.)
/// and raw sensitive PII literals (US SSNs, raw email addresses, Luhn-validated payment cards, IBANs)
/// from arbitrary privacy export text in linear `O(N)` time.
///
/// Returns `(redacted_text, redaction_count)`.
#[must_use]
pub fn redact_privacy_text(input: &str) -> (String, usize) {
    if input.is_empty() {
        return (String::new(), 0);
    }

    let (mut out, mut total) = ExportRedactionGate::new().redact(input);

    let (next, c) = redact_sk_api_keys(&out);
    out = next;
    total += c;

    let (next, c) = redact_github_tokens_relaxed(&out);
    out = next;
    total += c;

    let (next, c) = redact_email_addresses(&out);
    out = next;
    total += c;

    (out, total)
}

/// Verify that no raw credentials or sensitive PII literals remain in `text`.
///
/// Returns `Ok(())` when clean, or `Err(PrivacyExportError::UnredactedSensitiveData)` naming the
/// detected leak category. Runs in linear `O(N)` time.
pub fn assert_no_raw_pii_or_secrets(text: &str) -> Result<(), PrivacyExportError> {
    if text.is_empty() {
        return Ok(());
    }

    if let Some(category) = detect_first_unredacted_category(text) {
        return Err(PrivacyExportError::UnredactedSensitiveData {
            category: category.to_string(),
        });
    }

    Ok(())
}

/// Build deterministic regulatory control mappings covering all frameworks selected in `input`
/// (or all 5 supported frameworks when `input.frameworks` is empty).
#[must_use]
pub fn build_regulatory_control_mappings(
    input: &PrivacyEvidencePackInput,
) -> Vec<RegulatoryControlMapping> {
    let frameworks = resolved_frameworks(&input.frameworks);
    let activity_count = input.ropa_activities.len();
    let risk_count = input.dpia_risks.len();
    let high_residual_count = input
        .dpia_risks
        .iter()
        .filter(|r| {
            matches!(
                r.residual_risk,
                PrivacyRiskLevel::High | PrivacyRiskLevel::Critical
            )
        })
        .count();
    let activities_with_safeguards = input
        .ropa_activities
        .iter()
        .filter(|a| !a.technical_safeguards.is_empty())
        .count();
    let activities_with_legal_basis = input
        .ropa_activities
        .iter()
        .filter(|a| !a.legal_basis.trim().is_empty() && !a.retention_period.trim().is_empty())
        .count();
    let dsar = &input.dsar_summary;
    let shadow_pii = input.shadow_pii_count;
    let ai_notes_count = input.ai_governance_notes.len();

    let mut controls = Vec::new();
    for fw in frameworks {
        match fw {
            PrivacyFramework::Gdpr => {
                let art5_status = if activity_count > 0
                    && activities_with_legal_basis == activity_count
                    && shadow_pii == 0
                {
                    "evidenced"
                } else if activity_count > 0 {
                    "attention_required"
                } else {
                    "partial"
                };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::Gdpr,
                    citation: "GDPR Art. 5".to_string(),
                    control_title: "Principles relating to processing of personal data".to_string(),
                    status: art5_status.to_string(),
                    evidence_summary: format!(
                        "{activities_with_legal_basis}/{activity_count} activities document legal basis and retention; shadow PII count: {shadow_pii}."
                    ),
                });

                let art17_status = if dsar.failed_erasure_count > 0 {
                    "attention_required"
                } else if dsar.verified_erasure_count > 0 || dsar.total_requests == 0 {
                    "evidenced"
                } else {
                    "partial"
                };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::Gdpr,
                    citation: "GDPR Art. 17".to_string(),
                    control_title: "Right to erasure ('right to be forgotten')".to_string(),
                    status: art17_status.to_string(),
                    evidence_summary: format!(
                        "DSAR total: {}, within SLA: {}, verified erasures: {}, failed erasures: {}.",
                        dsar.total_requests,
                        dsar.completed_within_sla,
                        dsar.verified_erasure_count,
                        dsar.failed_erasure_count
                    ),
                });

                let art25_status = if shadow_pii == 0 && high_residual_count == 0 {
                    "evidenced"
                } else {
                    "attention_required"
                };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::Gdpr,
                    citation: "GDPR Art. 25".to_string(),
                    control_title: "Data protection by design and by default".to_string(),
                    status: art25_status.to_string(),
                    evidence_summary: format!(
                        "Shadow PII exposures: {shadow_pii}; high/critical residual DPIA risks: {high_residual_count}."
                    ),
                });

                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::Gdpr,
                    citation: "GDPR Art. 30".to_string(),
                    control_title: "Records of processing activities (ROPA)".to_string(),
                    status: if activity_count > 0 {
                        "evidenced"
                    } else {
                        "partial"
                    }
                    .to_string(),
                    evidence_summary: format!(
                        "{activity_count} processing activities recorded with controller/processor, purpose, legal basis, recipients, and retention."
                    ),
                });

                let art32_status =
                    if activity_count > 0 && activities_with_safeguards == activity_count {
                        "evidenced"
                    } else {
                        "attention_required"
                    };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::Gdpr,
                    citation: "GDPR Art. 32".to_string(),
                    control_title: "Security of processing".to_string(),
                    status: art32_status.to_string(),
                    evidence_summary: format!(
                        "{activities_with_safeguards}/{activity_count} activities specify technical safeguards; mandatory export redaction gate enforced."
                    ),
                });

                let art35_status = if risk_count > 0 && high_residual_count == 0 {
                    "evidenced"
                } else if risk_count > 0 {
                    "attention_required"
                } else {
                    "partial"
                };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::Gdpr,
                    citation: "GDPR Art. 35".to_string(),
                    control_title: "Data protection impact assessment (DPIA)".to_string(),
                    status: art35_status.to_string(),
                    evidence_summary: format!(
                        "{risk_count} LINDDUN-classified DPIA risks evaluated ({high_residual_count} high/critical residual)."
                    ),
                });
            }
            PrivacyFramework::CcpaCpra => {
                let delete_status = if dsar.failed_erasure_count > 0 || dsar.pending_requests > 0 {
                    "attention_required"
                } else if dsar.verified_erasure_count > 0 || dsar.total_requests == 0 {
                    "evidenced"
                } else {
                    "partial"
                };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::CcpaCpra,
                    citation: "CCPA/CPRA §1798.105".to_string(),
                    control_title: "Consumer right to delete personal information".to_string(),
                    status: delete_status.to_string(),
                    evidence_summary: format!(
                        "Verified deletion requests: {}, pending: {}, failed: {}, SLA completed: {}/{}.",
                        dsar.verified_erasure_count,
                        dsar.pending_requests,
                        dsar.failed_erasure_count,
                        dsar.completed_within_sla,
                        dsar.total_requests
                    ),
                });
            }
            PrivacyFramework::Hipaa => {
                let hipaa_status = if activity_count > 0
                    && activities_with_safeguards == activity_count
                    && shadow_pii == 0
                {
                    "evidenced"
                } else {
                    "attention_required"
                };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::Hipaa,
                    citation: "HIPAA §164.312".to_string(),
                    control_title:
                        "Technical safeguards (access, audit, integrity, transmission security)"
                            .to_string(),
                    status: hipaa_status.to_string(),
                    evidence_summary: format!(
                        "{activities_with_safeguards}/{activity_count} activities document technical safeguards; shadow PII/PHI findings: {shadow_pii}."
                    ),
                });
            }
            PrivacyFramework::Iso27701 => {
                let pims_status =
                    if activity_count > 0 && risk_count > 0 && high_residual_count == 0 {
                        "evidenced"
                    } else if activity_count > 0 || risk_count > 0 {
                        "attention_required"
                    } else {
                        "partial"
                    };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::Iso27701,
                    citation: "ISO/IEC 27701 §7.2–7.4".to_string(),
                    control_title:
                        "PIMS controller/processor ROPA, principal rights, and privacy by design"
                            .to_string(),
                    status: pims_status.to_string(),
                    evidence_summary: format!(
                        "ROPA activities: {activity_count}; DPIA risks: {risk_count}; verified DSAR erasures: {}.",
                        dsar.verified_erasure_count
                    ),
                });
            }
            PrivacyFramework::EuAiAct => {
                let art10_status = if shadow_pii == 0 && ai_notes_count > 0 {
                    "evidenced"
                } else if shadow_pii > 0 {
                    "attention_required"
                } else {
                    "partial"
                };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::EuAiAct,
                    citation: "EU AI Act Art. 10".to_string(),
                    control_title: "Data and data governance for AI systems".to_string(),
                    status: art10_status.to_string(),
                    evidence_summary: format!(
                        "Shadow PII findings affecting data lineage: {shadow_pii}; AI governance records: {ai_notes_count}."
                    ),
                });

                let art14_status = if ai_notes_count > 0 {
                    "evidenced"
                } else {
                    "partial"
                };
                controls.push(RegulatoryControlMapping {
                    framework: PrivacyFramework::EuAiAct,
                    citation: "EU AI Act Art. 14".to_string(),
                    control_title: "Human oversight and approval-gated intervention".to_string(),
                    status: art14_status.to_string(),
                    evidence_summary: format!(
                        "{ai_notes_count} human-oversight and AI governance notes captured alongside approval-gated audit controls."
                    ),
                });
            }
        }
    }
    controls
}

/// Export a redacted GDPR Article 30 Record of Processing Activities (ROPA) report in Markdown.
pub fn export_ropa_markdown(
    input: &PrivacyEvidencePackInput,
) -> Result<RedactedPrivacyExport, PrivacyExportError> {
    validate_input(input)?;
    let (clean, redaction_count) = redact_input(input);
    let frameworks = resolved_frameworks(&clean.frameworks);

    let mut out = String::new();
    out.push_str("# Record of Processing Activities (ROPA — GDPR Art. 30)\n\n");
    out.push_str(&format!(
        "- **Organization:** {}\n",
        clean.organization.trim()
    ));
    out.push_str(&format!("- **Workspace:** {}\n", clean.workspace.trim()));
    out.push_str(&format!(
        "- **Frameworks:** {}\n",
        frameworks
            .iter()
            .map(|f| f.display_name())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "- **Processing Activities:** {}\n",
        clean.ropa_activities.len()
    ));
    out.push_str(&format!(
        "- **Shadow PII Exposures Detected:** {}\n",
        clean.shadow_pii_count
    ));
    out.push_str(&format!(
        "- **Redaction Gate Substitutions:** {redaction_count}\n\n"
    ));

    if clean.ropa_activities.is_empty() {
        out.push_str("_No processing activities recorded._\n\n");
    } else {
        out.push_str("## Processing Register Summary\n\n");
        out.push_str(
            "| Activity | Role (Controller / Processor) | Purpose | Legal Basis | Retention | Safeguards |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for act in &clean.ropa_activities {
            let safeguards = join_or_none(&act.technical_safeguards);
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                sanitize_markdown_cell(&act.activity_name),
                sanitize_markdown_cell(&act.controller_or_processor),
                sanitize_markdown_cell(&act.purpose),
                sanitize_markdown_cell(&act.legal_basis),
                sanitize_markdown_cell(&act.retention_period),
                sanitize_markdown_cell(&safeguards),
            ));
        }
        out.push('\n');

        out.push_str("## Activity Details\n\n");
        for (idx, act) in clean.ropa_activities.iter().enumerate() {
            out.push_str(&format!(
                "### {}. {}\n\n",
                idx + 1,
                sanitize_markdown_cell(&act.activity_name)
            ));
            out.push_str(&format!(
                "- **Controller / Processor:** {}\n",
                act.controller_or_processor.trim()
            ));
            out.push_str(&format!("- **Purpose:** {}\n", act.purpose.trim()));
            out.push_str(&format!("- **Legal Basis:** {}\n", act.legal_basis.trim()));
            out.push_str(&format!(
                "- **Data Subject Categories:** {}\n",
                join_or_none(&act.data_subject_categories)
            ));
            out.push_str(&format!(
                "- **PII Categories:** {}\n",
                join_or_none(&act.pii_categories)
            ));
            out.push_str(&format!(
                "- **Recipients:** {}\n",
                join_or_none(&act.recipients)
            ));
            out.push_str(&format!(
                "- **Cross-Border Transfers:** {}\n",
                join_or_none(&act.cross_border_transfers)
            ));
            out.push_str(&format!(
                "- **Retention Period:** {}\n",
                act.retention_period.trim()
            ));
            out.push_str(&format!(
                "- **Technical & Organizational Safeguards:** {}\n\n",
                join_or_none(&act.technical_safeguards)
            ));
        }
    }

    finalize_export(
        PrivacyExportFormat::Markdown,
        out,
        redaction_count,
        frameworks,
    )
}

/// Export a redacted GDPR Article 35 / LINDDUN Data Protection Impact Assessment (DPIA) in Markdown.
pub fn export_dpia_markdown(
    input: &PrivacyEvidencePackInput,
) -> Result<RedactedPrivacyExport, PrivacyExportError> {
    validate_input(input)?;
    let (clean, redaction_count) = redact_input(input);
    let frameworks = resolved_frameworks(&clean.frameworks);

    let mut out = String::new();
    out.push_str("# Data Protection Impact Assessment (DPIA — GDPR Art. 35 / LINDDUN)\n\n");
    out.push_str(&format!(
        "- **Organization:** {}\n",
        clean.organization.trim()
    ));
    out.push_str(&format!("- **Workspace:** {}\n", clean.workspace.trim()));
    out.push_str(&format!(
        "- **Frameworks:** {}\n",
        frameworks
            .iter()
            .map(|f| f.display_name())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "- **Identified Privacy Risks:** {}\n",
        clean.dpia_risks.len()
    ));
    out.push_str(&format!(
        "- **Shadow PII Exposures:** {}\n",
        clean.shadow_pii_count
    ));
    out.push_str(&format!(
        "- **Redaction Gate Substitutions:** {redaction_count}\n\n"
    ));

    out.push_str("## LINDDUN Risk Matrix\n\n");
    if clean.dpia_risks.is_empty() {
        out.push_str("_No DPIA risk items recorded._\n\n");
    } else {
        out.push_str(
            "| ID | LINDDUN Category | Title | Likelihood | Impact | Inherent Score | Mitigations | Residual Risk |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for risk in &clean.dpia_risks {
            let mitigations = join_or_none(&risk.mitigations);
            out.push_str(&format!(
                "| {} | {} | {} | {}/5 | {}/5 | {} ({}) | {} | {} |\n",
                sanitize_markdown_cell(&risk.id),
                sanitize_markdown_cell(risk.linddun_category.label()),
                sanitize_markdown_cell(&risk.title),
                risk.likelihood,
                risk.impact,
                risk.inherent_score(),
                risk.inherent_level().label(),
                sanitize_markdown_cell(&mitigations),
                risk.residual_risk.label(),
            ));
        }
        out.push('\n');
    }

    out.push_str("## DSAR & Erasure Verification Summary\n\n");
    out.push_str(&format!(
        "- **Total Requests:** {} | **Completed Within SLA:** {} | **Pending:** {}\n",
        clean.dsar_summary.total_requests,
        clean.dsar_summary.completed_within_sla,
        clean.dsar_summary.pending_requests
    ));
    out.push_str(&format!(
        "- **Verified Erasures:** {} | **Failed Erasures:** {}\n",
        clean.dsar_summary.verified_erasure_count, clean.dsar_summary.failed_erasure_count
    ));
    if !clean.dsar_summary.notes.trim().is_empty() {
        out.push_str(&format!(
            "- **Notes:** {}\n",
            clean.dsar_summary.notes.trim()
        ));
    }
    out.push('\n');

    if !clean.ai_governance_notes.is_empty() {
        out.push_str("## AI Governance & Human Oversight Notes (EU AI Act Art. 10/14)\n\n");
        for note in &clean.ai_governance_notes {
            if !note.trim().is_empty() {
                out.push_str(&format!("- {}\n", note.trim()));
            }
        }
        out.push('\n');
    }

    finalize_export(
        PrivacyExportFormat::Markdown,
        out,
        redaction_count,
        frameworks,
    )
}

/// Export a redacted multi-framework regulatory evidence pack in pretty-printed JSON,
/// explicitly mapping controls to `GDPR Art. 5/17/25/30/32/35`, `CCPA/CPRA §1798.105`,
/// `HIPAA §164.312`, `ISO/IEC 27701`, and `EU AI Act Art. 10/14`.
pub fn export_regulatory_evidence_pack_json(
    input: &PrivacyEvidencePackInput,
) -> Result<RedactedPrivacyExport, PrivacyExportError> {
    validate_input(input)?;
    let (clean, redaction_count) = redact_input(input);
    let frameworks = resolved_frameworks(&clean.frameworks);
    let controls = build_regulatory_control_mappings(&clean);

    let mut linddun_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for risk in &clean.dpia_risks {
        *linddun_counts
            .entry(risk.linddun_category.as_str())
            .or_insert(0) += 1;
    }

    let payload = json!({
        "schema_version": PRIVACY_EXPORT_SCHEMA_VERSION,
        "organization": clean.organization,
        "workspace": clean.workspace,
        "frameworks": frameworks,
        "redaction_gate": {
            "enforced": true,
            "redaction_count": redaction_count
        },
        "summary": {
            "ropa_activity_count": clean.ropa_activities.len(),
            "dpia_risk_count": clean.dpia_risks.len(),
            "shadow_pii_count": clean.shadow_pii_count,
            "ai_governance_note_count": clean.ai_governance_notes.len(),
            "linddun_breakdown": linddun_counts
        },
        "regulatory_controls": controls,
        "ropa_activities": clean.ropa_activities,
        "dpia_risks": clean.dpia_risks.iter().map(|r| json!({
            "id": r.id,
            "linddun_category": r.linddun_category,
            "title": r.title,
            "likelihood": r.likelihood,
            "impact": r.impact,
            "inherent_score": r.inherent_score(),
            "inherent_level": r.inherent_level(),
            "mitigations": r.mitigations,
            "residual_risk": r.residual_risk
        })).collect::<Vec<_>>(),
        "dsar_summary": clean.dsar_summary,
        "ai_governance_notes": clean.ai_governance_notes
    });

    let rendered = serde_json::to_string_pretty(&payload)
        .map_err(|e| PrivacyExportError::Serialization(e.to_string()))?;

    finalize_export(
        PrivacyExportFormat::Json,
        rendered,
        redaction_count,
        frameworks,
    )
}

/// Export a redacted, zero-external-asset, strictly HTML-escaped Privacy Evidence Pack (`HTML`).
///
/// Every untrusted text field is scrubbed by the redaction gate and HTML-escaped via
/// [`escape_html`] so no XSS payload or raw secret/PII literal can appear in the output.
pub fn export_privacy_pack_html(
    input: &PrivacyEvidencePackInput,
) -> Result<RedactedPrivacyExport, PrivacyExportError> {
    validate_input(input)?;
    let (clean, redaction_count) = redact_input(input);
    let frameworks = resolved_frameworks(&clean.frameworks);
    let controls = build_regulatory_control_mappings(&clean);

    let framework_badges: String = frameworks
        .iter()
        .map(|fw| {
            format!(
                "<span class=\"badge\">{}</span>",
                escape_html(fw.display_name())
            )
        })
        .collect::<Vec<_>>()
        .join(" ");

    let ropa_rows: String = if clean.ropa_activities.is_empty() {
        "<tr><td colspan=\"7\">No processing activities recorded.</td></tr>".to_string()
    } else {
        clean
            .ropa_activities
            .iter()
            .map(|act| {
                format!(
                    "<tr><td><strong>{}</strong></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape_html(&act.activity_name),
                    escape_html(&act.controller_or_processor),
                    escape_html(&act.purpose),
                    escape_html(&act.legal_basis),
                    escape_html(&join_or_none(&act.pii_categories)),
                    escape_html(&act.retention_period),
                    escape_html(&join_or_none(&act.technical_safeguards)),
                )
            })
            .collect()
    };

    let dpia_rows: String = if clean.dpia_risks.is_empty() {
        "<tr><td colspan=\"7\">No DPIA risks recorded.</td></tr>".to_string()
    } else {
        clean
            .dpia_risks
            .iter()
            .map(|risk| {
                format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}/5 &times; {}/5 ({})</td><td>{}</td><td>{}</td><td><span class=\"badge risk-{}\">{}</span></td></tr>",
                    escape_html(&risk.id),
                    escape_html(risk.linddun_category.label()),
                    escape_html(&risk.title),
                    risk.likelihood,
                    risk.impact,
                    risk.inherent_score(),
                    escape_html(risk.inherent_level().label()),
                    escape_html(&join_or_none(&risk.mitigations)),
                    escape_html(risk.residual_risk.as_str()),
                    escape_html(risk.residual_risk.label()),
                )
            })
            .collect()
    };

    let control_rows: String = controls
        .iter()
        .map(|ctrl| {
            format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td><span class=\"badge\">{}</span></td><td>{}</td></tr>",
                escape_html(ctrl.framework.display_name()),
                escape_html(&ctrl.citation),
                escape_html(&ctrl.control_title),
                escape_html(&ctrl.status),
                escape_html(&ctrl.evidence_summary),
            )
        })
        .collect();

    let ai_notes_html: String = if clean.ai_governance_notes.is_empty() {
        "<p class=\"sub\">No AI governance notes supplied.</p>".to_string()
    } else {
        let items: String = clean
            .ai_governance_notes
            .iter()
            .filter(|n| !n.trim().is_empty())
            .map(|n| format!("<li>{}</li>", escape_html(n.trim())))
            .collect();
        if items.is_empty() {
            "<p class=\"sub\">No AI governance notes supplied.</p>".to_string()
        } else {
            format!("<ul>{items}</ul>")
        }
    };

    let dsar_notes_html = if clean.dsar_summary.notes.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<p><strong>DSAR Notes:</strong> {}</p>",
            escape_html(clean.dsar_summary.notes.trim())
        )
    };

    let html = format!(
        "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\" />
<title>Penta Redacted Privacy Evidence Pack &mdash; {org}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #16181d; background: #ffffff; margin: 32px auto; max-width: 1040px; line-height: 1.5; }}
  h1, h2 {{ margin: 0 0 10px; letter-spacing: -0.02em; }}
  h2 {{ margin-top: 24px; border-bottom: 1px solid #d9dde5; padding-bottom: 6px; }}
  .sub {{ font-size: 13px; color: #5b6270; margin-bottom: 12px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0; }}
  .kpi {{ border: 1px solid #d9dde5; border-radius: 8px; padding: 12px 14px; }}
  .kpi-label {{ font-size: 12px; color: #5b6270; }}
  .kpi-val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  .badge {{ display: inline-block; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 99px; border: 1px solid #d9dde5; background: #f5f7fa; }}
  .risk-low {{ background: #dcfce7; color: #166534; border-color: #86efac; }}
  .risk-medium {{ background: #fef3c7; color: #92400e; border-color: #fcd34d; }}
  .risk-high {{ background: #ffedd5; color: #9a3412; border-color: #fdba74; }}
  .risk-critical {{ background: #fee2e2; color: #991b1b; border-color: #fca5a5; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  th, td {{ border: 1px solid #d9dde5; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f8fafc; font-weight: 600; }}
  code {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; }}
</style>
</head>
<body>
  <h1>Penta Redacted Privacy &amp; Regulatory Evidence Pack</h1>
  <div class=\"sub\">Organization: <strong>{org}</strong> &bull; Workspace: <code>{ws}</code> &bull; Redactions Applied: <strong>{redactions}</strong></div>
  <div>{framework_badges}</div>
  <div class=\"kpi-grid\">
    <div class=\"kpi\"><div class=\"kpi-label\">ROPA Activities</div><div class=\"kpi-val\">{ropa_count}</div></div>
    <div class=\"kpi\"><div class=\"kpi-label\">DPIA Risks</div><div class=\"kpi-val\">{dpia_count}</div></div>
    <div class=\"kpi\"><div class=\"kpi-label\">Shadow PII Exposures</div><div class=\"kpi-val\">{shadow_pii}</div></div>
    <div class=\"kpi\"><div class=\"kpi-label\">Verified DSAR Erasures</div><div class=\"kpi-val\">{dsar_verified}</div></div>
  </div>
  <h2>Records of Processing Activities (GDPR Art. 30)</h2>
  <table>
    <thead><tr><th>Activity</th><th>Role</th><th>Purpose</th><th>Legal Basis</th><th>PII Categories</th><th>Retention</th><th>Safeguards</th></tr></thead>
    <tbody>{ropa_rows}</tbody>
  </table>
  <h2>Data Protection Impact Assessment (GDPR Art. 35 / LINDDUN)</h2>
  <table>
    <thead><tr><th>ID</th><th>LINDDUN</th><th>Title</th><th>Inherent</th><th>Level</th><th>Mitigations</th><th>Residual</th></tr></thead>
    <tbody>{dpia_rows}</tbody>
  </table>
  <h2>Regulatory Control Mapping</h2>
  <table>
    <thead><tr><th>Framework</th><th>Citation</th><th>Control</th><th>Status</th><th>Evidence Summary</th></tr></thead>
    <tbody>{control_rows}</tbody>
  </table>
  <h2>DSAR &amp; Erasure Audit</h2>
  <p>Total Requests: <strong>{dsar_total}</strong> &bull; Completed Within SLA: <strong>{dsar_sla}</strong> &bull; Pending: <strong>{dsar_pending}</strong> &bull; Verified Erasures: <strong>{dsar_verified}</strong> &bull; Failed Erasures: <strong>{dsar_failed}</strong></p>
  {dsar_notes_html}
  <h2>AI Governance &amp; Human Oversight (EU AI Act Art. 10/14)</h2>
  {ai_notes_html}
</body>
</html>",
        org = escape_html(clean.organization.trim()),
        ws = escape_html(clean.workspace.trim()),
        redactions = redaction_count,
        framework_badges = framework_badges,
        ropa_count = clean.ropa_activities.len(),
        dpia_count = clean.dpia_risks.len(),
        shadow_pii = clean.shadow_pii_count,
        dsar_verified = clean.dsar_summary.verified_erasure_count,
        ropa_rows = ropa_rows,
        dpia_rows = dpia_rows,
        control_rows = control_rows,
        dsar_total = clean.dsar_summary.total_requests,
        dsar_sla = clean.dsar_summary.completed_within_sla,
        dsar_pending = clean.dsar_summary.pending_requests,
        dsar_failed = clean.dsar_summary.failed_erasure_count,
        dsar_notes_html = dsar_notes_html,
        ai_notes_html = ai_notes_html,
    );

    finalize_export(PrivacyExportFormat::Html, html, redaction_count, frameworks)
}

// --- Internal validation, redaction, and linear O(N) scanners ---

fn finalize_export(
    format: PrivacyExportFormat,
    content: String,
    redaction_count: usize,
    frameworks_covered: Vec<PrivacyFramework>,
) -> Result<RedactedPrivacyExport, PrivacyExportError> {
    assert_no_raw_pii_or_secrets(&content)?;
    let content_blake3 = blake3::hash(content.as_bytes()).to_hex().to_string();
    Ok(RedactedPrivacyExport {
        format,
        schema_version: PRIVACY_EXPORT_SCHEMA_VERSION.to_string(),
        content,
        content_blake3,
        redaction_count,
        frameworks_covered,
    })
}

fn resolved_frameworks(frameworks: &[PrivacyFramework]) -> Vec<PrivacyFramework> {
    if frameworks.is_empty() {
        return PrivacyFramework::all().to_vec();
    }
    let unique: BTreeSet<PrivacyFramework> = frameworks.iter().copied().collect();
    unique.into_iter().collect()
}

fn validate_field_len(field: &'static str, value: &str) -> Result<(), PrivacyExportError> {
    if value.len() > MAX_FIELD_LEN {
        return Err(PrivacyExportError::FieldTooLong {
            field,
            len: value.len(),
            max: MAX_FIELD_LEN,
        });
    }
    Ok(())
}

fn validate_required_field(field: &'static str, value: &str) -> Result<(), PrivacyExportError> {
    if value.trim().is_empty() {
        return Err(PrivacyExportError::EmptyField { field });
    }
    validate_field_len(field, value)
}

fn validate_string_list(
    field: &'static str,
    items: &[String],
    max_items: usize,
) -> Result<(), PrivacyExportError> {
    if items.len() > max_items {
        return Err(PrivacyExportError::TooManyItems {
            field,
            count: items.len(),
            max: max_items,
        });
    }
    for item in items {
        validate_field_len(field, item)?;
    }
    Ok(())
}

fn validate_input(input: &PrivacyEvidencePackInput) -> Result<(), PrivacyExportError> {
    validate_required_field("organization", &input.organization)?;
    validate_required_field("workspace", &input.workspace)?;

    if input.ropa_activities.len() > MAX_PRIVACY_ACTIVITIES {
        return Err(PrivacyExportError::TooManyActivities {
            count: input.ropa_activities.len(),
            max: MAX_PRIVACY_ACTIVITIES,
        });
    }
    if input.dpia_risks.len() > MAX_PRIVACY_RISKS {
        return Err(PrivacyExportError::TooManyRisks {
            count: input.dpia_risks.len(),
            max: MAX_PRIVACY_RISKS,
        });
    }
    validate_string_list(
        "ai_governance_notes",
        &input.ai_governance_notes,
        MAX_AI_GOVERNANCE_NOTES,
    )?;
    validate_field_len("dsar_summary.notes", &input.dsar_summary.notes)?;

    for act in &input.ropa_activities {
        validate_required_field("ropa_activities[].activity_name", &act.activity_name)?;
        validate_field_len(
            "ropa_activities[].controller_or_processor",
            &act.controller_or_processor,
        )?;
        validate_field_len("ropa_activities[].purpose", &act.purpose)?;
        validate_field_len("ropa_activities[].legal_basis", &act.legal_basis)?;
        validate_field_len("ropa_activities[].retention_period", &act.retention_period)?;
        validate_string_list(
            "ropa_activities[].data_subject_categories",
            &act.data_subject_categories,
            MAX_LIST_ITEMS_PER_FIELD,
        )?;
        validate_string_list(
            "ropa_activities[].pii_categories",
            &act.pii_categories,
            MAX_LIST_ITEMS_PER_FIELD,
        )?;
        validate_string_list(
            "ropa_activities[].recipients",
            &act.recipients,
            MAX_LIST_ITEMS_PER_FIELD,
        )?;
        validate_string_list(
            "ropa_activities[].cross_border_transfers",
            &act.cross_border_transfers,
            MAX_LIST_ITEMS_PER_FIELD,
        )?;
        validate_string_list(
            "ropa_activities[].technical_safeguards",
            &act.technical_safeguards,
            MAX_LIST_ITEMS_PER_FIELD,
        )?;
    }

    for risk in &input.dpia_risks {
        validate_required_field("dpia_risks[].id", &risk.id)?;
        validate_required_field("dpia_risks[].title", &risk.title)?;
        if !(1..=5).contains(&risk.likelihood) {
            let (safe_id, _) = redact_privacy_text(&risk.id);
            return Err(PrivacyExportError::InvalidRiskRating {
                risk_id: safe_id,
                field: "likelihood",
                value: risk.likelihood,
            });
        }
        if !(1..=5).contains(&risk.impact) {
            let (safe_id, _) = redact_privacy_text(&risk.id);
            return Err(PrivacyExportError::InvalidRiskRating {
                risk_id: safe_id,
                field: "impact",
                value: risk.impact,
            });
        }
        validate_string_list(
            "dpia_risks[].mitigations",
            &risk.mitigations,
            MAX_LIST_ITEMS_PER_FIELD,
        )?;
    }

    Ok(())
}

fn scrub_field(raw: &str, total: &mut usize) -> String {
    let (clean, count) = redact_privacy_text(raw);
    *total += count;
    clean
}

fn scrub_list(items: &[String], total: &mut usize) -> Vec<String> {
    items.iter().map(|item| scrub_field(item, total)).collect()
}

fn redact_input(input: &PrivacyEvidencePackInput) -> (PrivacyEvidencePackInput, usize) {
    let mut total = 0usize;

    let organization = scrub_field(&input.organization, &mut total);
    let workspace = scrub_field(&input.workspace, &mut total);
    let dsar_notes = scrub_field(&input.dsar_summary.notes, &mut total);

    let ropa_activities = input
        .ropa_activities
        .iter()
        .map(|act| RopaActivity {
            activity_name: scrub_field(&act.activity_name, &mut total),
            controller_or_processor: scrub_field(&act.controller_or_processor, &mut total),
            purpose: scrub_field(&act.purpose, &mut total),
            legal_basis: scrub_field(&act.legal_basis, &mut total),
            data_subject_categories: scrub_list(&act.data_subject_categories, &mut total),
            pii_categories: scrub_list(&act.pii_categories, &mut total),
            recipients: scrub_list(&act.recipients, &mut total),
            cross_border_transfers: scrub_list(&act.cross_border_transfers, &mut total),
            retention_period: scrub_field(&act.retention_period, &mut total),
            technical_safeguards: scrub_list(&act.technical_safeguards, &mut total),
        })
        .collect();

    let dpia_risks = input
        .dpia_risks
        .iter()
        .map(|risk| DpiaRiskItem {
            id: scrub_field(&risk.id, &mut total),
            linddun_category: risk.linddun_category,
            title: scrub_field(&risk.title, &mut total),
            likelihood: risk.likelihood,
            impact: risk.impact,
            mitigations: scrub_list(&risk.mitigations, &mut total),
            residual_risk: risk.residual_risk,
        })
        .collect();

    let ai_governance_notes = scrub_list(&input.ai_governance_notes, &mut total);

    let clean = PrivacyEvidencePackInput {
        organization,
        workspace,
        frameworks: input.frameworks.clone(),
        ropa_activities,
        dpia_risks,
        dsar_summary: DsarSummary {
            total_requests: input.dsar_summary.total_requests,
            completed_within_sla: input.dsar_summary.completed_within_sla,
            pending_requests: input.dsar_summary.pending_requests,
            verified_erasure_count: input.dsar_summary.verified_erasure_count,
            failed_erasure_count: input.dsar_summary.failed_erasure_count,
            notes: dsar_notes,
        },
        shadow_pii_count: input.shadow_pii_count,
        ai_governance_notes,
    };
    (clean, total)
}

fn join_or_none(items: &[String]) -> String {
    let filtered: Vec<&str> = items
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if filtered.is_empty() {
        "None".to_string()
    } else {
        filtered.join(", ")
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_sk_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn is_privacy_placeholder(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    low.contains("redacted") || low.contains("{{vault:")
}

/// Linear `O(N)` redactor for `sk-...` (OpenAI, Anthropic, generic API keys).
fn redact_sk_api_keys(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let boundary = i == 0 || (!is_word_byte(bytes[i - 1]) && bytes[i - 1] != b'-');
        if boundary && bytes[i..].starts_with(b"sk-") {
            let mut end = i + 3;
            while end < bytes.len() && is_sk_token_byte(bytes[end]) {
                end += 1;
            }
            let tail_len = end - (i + 3);
            let boundary_after = end == bytes.len() || !is_word_byte(bytes[end]);
            if (12..=200).contains(&tail_len) && boundary_after {
                let cand = &input[i..end];
                if !is_privacy_placeholder(cand) {
                    out.push_str("[REDACTED:SEC-API-KEY]");
                    count += 1;
                    i = end;
                    continue;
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

/// Linear `O(N)` redactor for GitHub tokens (`ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`) of
/// variable length (`12..=64` tail characters) not already caught by fixed-width 40-char scanning.
fn redact_github_tokens_relaxed(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        if boundary
            && i + 4 <= bytes.len()
            && matches!(
                &bytes[i..i + 4],
                b"ghp_" | b"gho_" | b"ghs_" | b"ghu_" | b"ghr_"
            )
        {
            let mut end = i + 4;
            while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            let tail_len = end - (i + 4);
            let boundary_after = end == bytes.len() || !is_word_byte(bytes[end]);
            if (12..=64).contains(&tail_len) && boundary_after {
                let cand = &input[i..end];
                if !is_privacy_placeholder(cand) {
                    out.push_str("[REDACTED:SEC-GITHUB-PAT]");
                    count += 1;
                    i = end;
                    continue;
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

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_valid_email_local(local: &[u8]) -> bool {
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    if local[0] == b'.' || local[local.len() - 1] == b'.' {
        return false;
    }
    if !local.iter().any(u8::is_ascii_alphanumeric) {
        return false;
    }
    !local.windows(2).any(|w| w == b"..")
}

fn is_valid_email_domain(domain: &[u8]) -> bool {
    if domain.len() < 4 || domain.len() > 253 {
        return false;
    }
    if domain[0] == b'.' || domain[domain.len() - 1] == b'.' {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label: &[u8] = b"";
    for label in domain.split(|&b| b == b'.') {
        if label.is_empty()
            || label.len() > 63
            || label[0] == b'-'
            || label[label.len() - 1] == b'-'
        {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    label_count >= 2
        && (2..=24).contains(&last_label.len())
        && last_label.iter().all(u8::is_ascii_alphabetic)
}

/// Linear `O(N)` redactor for raw email addresses (`local@domain.tld`).
fn redact_email_addresses(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let can_start_local = is_email_local_byte(bytes[i])
            && bytes[i] != b'.'
            && (i == 0 || (!is_email_local_byte(bytes[i - 1]) && bytes[i - 1] != b'@'));

        if can_start_local {
            let mut j = i;
            while j < bytes.len() && is_email_local_byte(bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'@' {
                let local = &bytes[i..j];
                let dom_start = j + 1;
                let mut dom_end = dom_start;
                while dom_end < bytes.len() && is_email_domain_byte(bytes[dom_end]) {
                    dom_end += 1;
                }
                // Trim trailing dots/hyphens (e.g. sentence-ending period `alice@corp.com.`).
                while dom_end > dom_start && matches!(bytes[dom_end - 1], b'.' | b'-') {
                    dom_end -= 1;
                }
                let domain = &bytes[dom_start..dom_end];
                let after_ok = dom_end == bytes.len()
                    || (!bytes[dom_end].is_ascii_alphanumeric() && bytes[dom_end] != b'@');
                if after_ok && is_valid_email_local(local) && is_valid_email_domain(domain) {
                    out.push_str("[REDACTED:PII-EMAIL]");
                    count += 1;
                    i = dom_end;
                    continue;
                }
                // Advance past the non-email `local@` prefix so every byte is visited at most twice.
                out.push_str(&input[i..dom_start]);
                i = dom_start;
                continue;
            }
            out.push_str(&input[i..j]);
            i = j;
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

fn detect_first_unredacted_category(text: &str) -> Option<&'static str> {
    let (_, gate_hits) = ExportRedactionGate::new().redact(text);
    if gate_hits > 0 {
        return Some("credential_or_regulated_pii");
    }
    let (_, sk_hits) = redact_sk_api_keys(text);
    if sk_hits > 0 {
        return Some("api_key_sk");
    }
    let (_, gh_hits) = redact_github_tokens_relaxed(text);
    if gh_hits > 0 {
        return Some("github_token");
    }
    let (_, email_hits) = redact_email_addresses(text);
    if email_hits > 0 {
        return Some("raw_email_address");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> PrivacyEvidencePackInput {
        PrivacyEvidencePackInput {
            organization: "Acme Privacy Lab".to_string(),
            workspace: "ws-privacy-q4".to_string(),
            frameworks: PrivacyFramework::all().to_vec(),
            ropa_activities: vec![RopaActivity {
                activity_name: "Customer Onboarding & Billing".to_string(),
                controller_or_processor: "Data Controller".to_string(),
                purpose: "Account provisioning and invoice fulfillment".to_string(),
                legal_basis: "GDPR Art. 6(1)(b) Contract".to_string(),
                data_subject_categories: vec![
                    "Customers".to_string(),
                    "Billing Contacts".to_string(),
                ],
                pii_categories: vec![
                    "Contact identifiers".to_string(),
                    "Payment tokens".to_string(),
                ],
                recipients: vec!["Payment Processor Sub-processor".to_string()],
                cross_border_transfers: vec!["EU -> US (SCCs + TIA)".to_string()],
                retention_period: "7 years statutory tax retention".to_string(),
                technical_safeguards: vec![
                    "TLS 1.3".to_string(),
                    "AES-256-GCM at rest".to_string(),
                    "Tokenized PAN storage".to_string(),
                ],
            }],
            dpia_risks: vec![
                DpiaRiskItem {
                    id: "DPIA-001".to_string(),
                    linddun_category: LinddunCategory::DataDisclosure,
                    title: "Unmasked telemetry logs leaking customer identifiers".to_string(),
                    likelihood: 4,
                    impact: 5,
                    mitigations: vec![
                        "Structured log redaction pipeline".to_string(),
                        "Automated shadow PII CI gate".to_string(),
                    ],
                    residual_risk: PrivacyRiskLevel::Low,
                },
                DpiaRiskItem {
                    id: "DPIA-002".to_string(),
                    linddun_category: LinddunCategory::Linking,
                    title: "Pre-consent analytics beacon linking device sessions".to_string(),
                    likelihood: 3,
                    impact: 4,
                    mitigations: vec![
                        "Consent-gated script loader and GPC enforcement".to_string(),
                    ],
                    residual_risk: PrivacyRiskLevel::Medium,
                },
            ],
            dsar_summary: DsarSummary {
                total_requests: 12,
                completed_within_sla: 12,
                pending_requests: 0,
                verified_erasure_count: 10,
                failed_erasure_count: 0,
                notes: "All Art. 17 erasure probes verified zero residual records.".to_string(),
            },
            shadow_pii_count: 0,
            ai_governance_notes: vec![
                "Training corpus stripped of direct identifiers before model fine-tuning."
                    .to_string(),
                "Human-in-the-loop approval gate enforced for high-impact DSAR actions."
                    .to_string(),
            ],
        }
    }

    #[test]
    fn ropa_markdown_export_renders_gdpr_art30_register_and_passes_redaction_gate()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = sample_input();
        let exported = export_ropa_markdown(&input)?;
        assert_eq!(exported.format, PrivacyExportFormat::Markdown);
        assert_eq!(exported.schema_version, PRIVACY_EXPORT_SCHEMA_VERSION);
        assert_eq!(exported.redaction_count, 0);
        assert_eq!(exported.content_blake3.len(), 64);
        assert!(exported.content.contains("GDPR Art. 30"));
        assert!(
            exported
                .content
                .contains(&sanitize_markdown_cell("Customer Onboarding & Billing"))
        );
        assert!(exported.content.contains("GDPR Art. 6(1)(b) Contract"));
        assert!(exported.content.contains("EU -> US (SCCs + TIA)"));
        assert!(exported.content.contains("AES-256-GCM at rest"));
        assert_no_raw_pii_or_secrets(&exported.content)?;
        Ok(())
    }

    #[test]
    fn dpia_markdown_export_renders_linddun_scores_and_ai_governance_notes()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = sample_input();
        let exported = export_dpia_markdown(&input)?;
        assert_eq!(exported.format, PrivacyExportFormat::Markdown);
        assert_eq!(exported.redaction_count, 0);
        assert!(exported.content.contains("GDPR Art. 35 / LINDDUN"));
        assert!(exported.content.contains("DPIA-001"));
        assert!(
            exported
                .content
                .contains(&sanitize_markdown_cell("Data Disclosure (D)"))
        );
        assert!(exported.content.contains("4/5"));
        assert!(exported.content.contains("5/5"));
        assert!(exported.content.contains("20 (Critical)"));
        assert!(exported.content.contains("DPIA-002"));
        assert!(
            exported
                .content
                .contains(&sanitize_markdown_cell("Linking (L)"))
        );
        assert!(exported.content.contains("EU AI Act Art. 10/14"));
        assert!(exported.content.contains("Verified Erasures:** 10"));
        assert_no_raw_pii_or_secrets(&exported.content)?;
        Ok(())
    }

    #[test]
    fn regulatory_json_export_maps_all_five_frameworks_explicitly()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = sample_input();
        let exported = export_regulatory_evidence_pack_json(&input)?;
        assert_eq!(exported.format, PrivacyExportFormat::Json);
        assert_eq!(exported.frameworks_covered.len(), 5);

        let parsed: serde_json::Value = serde_json::from_str(&exported.content)?;
        assert_eq!(parsed["schema_version"], PRIVACY_EXPORT_SCHEMA_VERSION);
        assert_eq!(parsed["redaction_gate"]["enforced"], true);

        let controls = parsed["regulatory_controls"]
            .as_array()
            .ok_or("missing regulatory_controls array")?;
        let citations: Vec<&str> = controls
            .iter()
            .filter_map(|c| c["citation"].as_str())
            .collect();

        for required in [
            "GDPR Art. 5",
            "GDPR Art. 17",
            "GDPR Art. 25",
            "GDPR Art. 30",
            "GDPR Art. 32",
            "GDPR Art. 35",
            "CCPA/CPRA §1798.105",
            "HIPAA §164.312",
            "ISO/IEC 27701 §7.2–7.4",
            "EU AI Act Art. 10",
            "EU AI Act Art. 14",
        ] {
            assert!(
                citations.contains(&required),
                "expected regulatory citation '{required}' in {citations:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn redaction_gate_scrubs_planted_secrets_and_raw_pii_across_all_export_formats()
    -> Result<(), Box<dyn std::error::Error>> {
        // Construct realistic test literals without committing static live credentials.
        let fake_sk = format!("{}{}", "sk-proj-", "A1b2C3d4E5f6G7h8I9j0");
        let fake_ghp = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
        let fake_aws = format!("{}{}", "AKIA", "9X8W7V6U5T4S3R2Q");
        let fake_bearer = format!("Bearer {}", "eyJhbGciOiJIUzI1NiJ9.payload.sig");
        let fake_pem = format!(
            "{}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n{}",
            "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"
        );
        let fake_ssn = "123-45-6789";
        let fake_email = "jane.doe@victim-corp.org";
        let fake_pan = "4111-1111-1111-1111";

        let mut input = sample_input();
        input.ropa_activities[0].purpose =
            format!("Sync billing for {fake_email} with card {fake_pan} and SSN {fake_ssn}");
        input.ropa_activities[0].technical_safeguards.push(format!(
            "Misconfigured key {fake_sk}, token {fake_ghp}, aws {fake_aws}"
        ));
        input.dpia_risks[0].mitigations.push(format!(
            "Rotate {fake_bearer} and scrub PEM block: {fake_pem}"
        ));
        input.dsar_summary.notes = format!("Erased record for {fake_email} ({fake_ssn}).");

        // Direct assertion catches raw secrets/PII before redaction.
        assert!(assert_no_raw_pii_or_secrets(&input.ropa_activities[0].purpose).is_err());
        assert!(
            assert_no_raw_pii_or_secrets(&input.ropa_activities[0].technical_safeguards[3])
                .is_err()
        );

        let exports = [
            export_ropa_markdown(&input)?,
            export_dpia_markdown(&input)?,
            export_regulatory_evidence_pack_json(&input)?,
            export_privacy_pack_html(&input)?,
        ];

        for export in &exports {
            assert!(
                export.redaction_count >= 9,
                "expected >= 9 redactions in {:?}, got {}",
                export.format,
                export.redaction_count
            );
            for secret in [
                fake_sk.as_str(),
                fake_ghp.as_str(),
                fake_aws.as_str(),
                "eyJhbGciOiJIUzI1NiJ9",
                "BEGIN RSA PRIVATE KEY",
                fake_ssn,
                fake_email,
                fake_pan,
            ] {
                assert!(
                    !export.content.contains(secret),
                    "leaked raw sensitive value '{secret}' in {:?} export",
                    export.format
                );
            }
            assert_no_raw_pii_or_secrets(&export.content)?;
        }
        Ok(())
    }

    #[test]
    fn html_export_strictly_escapes_xss_payloads_and_enforces_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut input = sample_input();
        input.organization = "Acme <script>alert('org')</script> & \"Co\"".to_string();
        input.ropa_activities[0].activity_name =
            "Onboarding <img src=x onerror=alert(1)>".to_string();
        input.dpia_risks[0].title = "Risk \"><svg/onload=alert(2)>".to_string();
        input.dsar_summary.notes = "Notes <iframe src='javascript:alert(3)'></iframe>".to_string();
        input
            .ai_governance_notes
            .push("Review <script>fetch('/steal')</script>".to_string());

        let exported = export_privacy_pack_html(&input)?;
        assert_eq!(exported.format, PrivacyExportFormat::Html);
        assert!(!exported.content.contains("<script>"));
        assert!(!exported.content.contains("<img "));
        assert!(!exported.content.contains("<svg/onload"));
        assert!(!exported.content.contains("<iframe "));
        assert!(
            exported
                .content
                .contains("&lt;script&gt;alert(&#39;org&#39;)&lt;/script&gt;")
        );
        assert!(
            exported
                .content
                .contains("&lt;img src=x onerror=alert(1)&gt;")
        );
        assert_no_raw_pii_or_secrets(&exported.content)?;

        // Bounded validation checks: out-of-range rating, oversized field, too many activities/risks.
        let mut bad_rating = sample_input();
        bad_rating.dpia_risks[0].likelihood = 6;
        assert!(matches!(
            export_dpia_markdown(&bad_rating),
            Err(PrivacyExportError::InvalidRiskRating {
                field: "likelihood",
                value: 6,
                ..
            })
        ));

        let mut too_long = sample_input();
        too_long.organization = "A".repeat(MAX_FIELD_LEN + 1);
        assert!(matches!(
            export_ropa_markdown(&too_long),
            Err(PrivacyExportError::FieldTooLong {
                field: "organization",
                ..
            })
        ));

        let mut too_many_activities = sample_input();
        let template = too_many_activities.ropa_activities[0].clone();
        too_many_activities.ropa_activities = vec![template; MAX_PRIVACY_ACTIVITIES + 1];
        assert!(matches!(
            export_ropa_markdown(&too_many_activities),
            Err(PrivacyExportError::TooManyActivities { .. })
        ));

        let mut too_many_risks = sample_input();
        let risk_template = too_many_risks.dpia_risks[0].clone();
        too_many_risks.dpia_risks = vec![risk_template; MAX_PRIVACY_RISKS + 1];
        assert!(matches!(
            export_dpia_markdown(&too_many_risks),
            Err(PrivacyExportError::TooManyRisks { .. })
        ));
        Ok(())
    }

    #[test]
    fn redaction_is_utf8_safe_and_handles_multibyte_text_around_emails_and_tokens()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = "担当者: 田中太郎 (tanaka.taro@example-jp.co.jp) — キー sk-live998877665544332211 — 完了";
        let (redacted, count) = redact_privacy_text(input);
        assert_eq!(count, 2);
        assert!(redacted.contains("担当者: 田中太郎 ([REDACTED:PII-EMAIL])"));
        assert!(redacted.contains("[REDACTED:SEC-API-KEY]"));
        assert!(redacted.contains("完了"));
        assert!(!redacted.contains("tanaka.taro@example-jp.co.jp"));
        assert!(!redacted.contains("sk-live998877665544332211"));
        assert_no_raw_pii_or_secrets(&redacted)?;
        Ok(())
    }
}

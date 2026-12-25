//! What the tools of the Privacy pane that predate the pane's rebuild still need: the
//! evidence-pack formats, the erasure check's form model, and the words for their results.

use domain::{
    HeaderList, PrivacyEvidencePackInput, RedactedPrivacyExport, export_dpia_markdown,
    export_privacy_pack_html, export_regulatory_evidence_pack_json, export_ropa_markdown,
};
use policy::ActionRisk;
use protect::{
    ConsentBasis, LinddunCategory as LineageLinddunCategory, PrivacyFinding, PrivacyLineageReport,
    PrivacySeverity as LineageSeverity, SecretScanner,
};
use proxy::{
    DsarSurfaceResult, DsarSurfaceStatus, DsarVerdict, DsarVerifyConfig, PrivacyFindingCategory,
    PrivacySeverity as AuditSeverity,
};
use weft::kit::Tone;
use workflow::WorkflowNodeKind;

/// The evidence-pack artifacts the Exports tab renders from a pack's JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportPreviewFormat {
    #[default]
    RopaMarkdown,
    DpiaMarkdown,
    RegulatoryJson,
    SafeHtml,
}

impl ExportPreviewFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::RopaMarkdown => "ROPA Markdown",
            Self::DpiaMarkdown => "DPIA Markdown",
            Self::RegulatoryJson => "Regulatory JSON",
            Self::SafeHtml => "Safe HTML",
        }
    }
}

/// Parse newline-, space- or comma-separated verification URLs into a non-empty `Vec<String>`.
///
/// A comma separates two URLs only where the text after it carries a scheme (`://`), so a comma
/// inside a URL (`?fields=email,phone`) stays part of it.
pub fn parse_verify_urls(raw: &str) -> Result<Vec<String>, String> {
    let mut urls: Vec<String> = Vec::new();
    for token in raw.split_whitespace() {
        let mut current: Option<String> = None;
        for piece in token.split(',').filter(|p| !p.is_empty()) {
            match current.as_mut() {
                Some(url) if !piece.contains("://") => {
                    url.push(',');
                    url.push_str(piece);
                }
                _ => {
                    urls.extend(current.take());
                    current = Some(piece.to_string());
                }
            }
        }
        urls.extend(current);
    }
    if urls.is_empty() {
        return Err("Provide at least one scoped verification URL (one per line).".to_string());
    }
    Ok(urls)
}

/// Parse comma- or newline-separated optional extra canary markers.
#[must_use]
pub fn parse_extra_canaries(raw: &str) -> Vec<String> {
    raw.split([',', '\n', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Borrowed form inputs for constructing a validated [`DsarVerifyConfig`].
pub struct DsarFormDraft<'a> {
    pub subject_id: &'a str,
    pub canary_marker: &'a str,
    pub extra_canaries_raw: &'a str,
    pub erasure_method: &'a str,
    pub erasure_url: &'a str,
    pub verify_urls_raw: &'a str,
    pub run_pre_check: bool,
    pub case_insensitive_match: bool,
}

/// Build a validated [`DsarVerifyConfig`] from the pane's DSAR form fields.
pub fn build_dsar_verify_config(draft: &DsarFormDraft<'_>) -> Result<DsarVerifyConfig, String> {
    let subject = draft.subject_id.trim();
    if subject.is_empty() {
        return Err("DSAR subject ID must not be empty.".to_string());
    }
    let canary = draft.canary_marker.trim();
    if canary.is_empty() {
        return Err("Synthetic canary marker must not be empty.".to_string());
    }
    let url = draft.erasure_url.trim();
    if url.is_empty() {
        return Err("Scoped erasure URL must not be empty.".to_string());
    }
    let verify_urls = parse_verify_urls(draft.verify_urls_raw)?;
    Ok(DsarVerifyConfig {
        subject_id: subject.to_string(),
        canary_marker: canary.to_string(),
        extra_canary_markers: parse_extra_canaries(draft.extra_canaries_raw),
        erasure_method: draft.erasure_method.trim().to_ascii_uppercase(),
        erasure_url: url.to_string(),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls,
        run_pre_check: draft.run_pre_check,
        case_insensitive_match: draft.case_insensitive_match,
    })
}

/// Render a redacted privacy export artifact in the requested [`ExportPreviewFormat`].
pub fn render_privacy_export(
    input: &PrivacyEvidencePackInput,
    format: ExportPreviewFormat,
) -> Result<RedactedPrivacyExport, String> {
    // The domain gate knows token formats and personal data; headers, cookies and written
    // passwords are safe mode's.
    let (input, masked) = SecretScanner::new()
        .redact_safe_strings(input)
        .map_err(|err| err.to_string())?;
    let input = &input;
    let res = match format {
        ExportPreviewFormat::RopaMarkdown => export_ropa_markdown(input),
        ExportPreviewFormat::DpiaMarkdown => export_dpia_markdown(input),
        ExportPreviewFormat::RegulatoryJson => export_regulatory_evidence_pack_json(input),
        ExportPreviewFormat::SafeHtml => export_privacy_pack_html(input),
    };
    let mut artifact = res.map_err(|err| err.to_string())?;
    artifact.redaction_count += masked;
    Ok(artifact)
}

/// Filter lineage findings that represent AI training-data governance alerts
/// (EU AI Act Art. 10 / GDPR Art. 5 & 25).
#[must_use]
pub fn ai_governance_alerts(report: &PrivacyLineageReport) -> Vec<&PrivacyFinding> {
    report
        .findings
        .iter()
        .filter(|f| {
            f.id.starts_with("PRIV-AI-TRAIN-GOV")
                || f.compliance_refs.iter().any(|r| r.contains("EU AI Act"))
        })
        .collect()
}

pub(super) fn lineage_severity_tone(sev: LineageSeverity) -> Tone {
    match sev {
        LineageSeverity::Critical | LineageSeverity::High => Tone::Danger,
        LineageSeverity::Medium => Tone::Warning,
        LineageSeverity::Low => Tone::Neutral,
    }
}

pub(super) fn lineage_severity_label(sev: LineageSeverity) -> &'static str {
    match sev {
        LineageSeverity::Critical => "Critical",
        LineageSeverity::High => "High",
        LineageSeverity::Medium => "Medium",
        LineageSeverity::Low => "Low",
    }
}

pub(super) fn audit_severity_tone(sev: AuditSeverity) -> Tone {
    match sev {
        AuditSeverity::Critical | AuditSeverity::High => Tone::Danger,
        AuditSeverity::Medium => Tone::Warning,
        AuditSeverity::Low | AuditSeverity::Info => Tone::Neutral,
    }
}

pub(super) fn audit_severity_label(sev: AuditSeverity) -> &'static str {
    match sev {
        AuditSeverity::Critical => "Critical",
        AuditSeverity::High => "High",
        AuditSeverity::Medium => "Medium",
        AuditSeverity::Low => "Low",
        AuditSeverity::Info => "Info",
    }
}

pub(super) fn linddun_label(cat: LineageLinddunCategory) -> &'static str {
    match cat {
        LineageLinddunCategory::Linkability => "Linkability",
        LineageLinddunCategory::Identifiability => "Identifiability",
        LineageLinddunCategory::NonRepudiation => "Non-repudiation",
        LineageLinddunCategory::Detectability => "Detectability",
        LineageLinddunCategory::DisclosureOfInformation => "Disclosure of information",
        LineageLinddunCategory::Unawareness => "Unawareness",
        LineageLinddunCategory::NonCompliance => "Non-compliance",
    }
}

pub(super) fn consent_basis_label(basis: ConsentBasis) -> &'static str {
    match basis {
        ConsentBasis::Unknown => "Unknown",
        ConsentBasis::None => "None",
        ConsentBasis::ExplicitConsent => "Consent",
        ConsentBasis::Contract => "Contract",
        ConsentBasis::LegalObligation => "Legal obligation",
        ConsentBasis::LegitimateInterest => "Legitimate interest",
        ConsentBasis::Anonymized => "Anonymized",
    }
}

pub(super) fn consent_basis_tone(basis: ConsentBasis) -> Tone {
    match basis {
        ConsentBasis::ExplicitConsent | ConsentBasis::Anonymized => Tone::Success,
        ConsentBasis::Contract | ConsentBasis::LegalObligation => Tone::Neutral,
        ConsentBasis::LegitimateInterest => Tone::Warning,
        ConsentBasis::Unknown | ConsentBasis::None => Tone::Danger,
    }
}

pub(super) fn audit_category_label(cat: PrivacyFindingCategory) -> &'static str {
    match cat {
        PrivacyFindingCategory::PreConsentTrackerBeacon => "Tracker beacon",
        PrivacyFindingCategory::PreConsentTrackingCookie => "Tracking cookie",
        PrivacyFindingCategory::UrlQueryPiiLeak => "PII in URL",
        PrivacyFindingCategory::RefererPiiLeak => "PII in Referer",
        PrivacyFindingCategory::FingerprintingTelemetry => "Fingerprinting",
        PrivacyFindingCategory::QuasiIdentifierReidentification => "Quasi-identifiers",
    }
}

pub(super) fn dsar_verdict_label(verdict: DsarVerdict) -> &'static str {
    match verdict {
        DsarVerdict::Erased => "Erased",
        DsarVerdict::RetainedPii => "Retained PII",
        DsarVerdict::ErasureRequestFailed => "Erasure failed",
        DsarVerdict::PreCheckNotFound => "Canary not found first",
        DsarVerdict::Unconfirmed => "Not confirmed",
    }
}

/// A saved check holds its verdict as the words that were shown.
pub(super) mod saved_verdict {
    use proxy::DsarVerdict;
    use serde::{Deserialize, Deserializer, Serializer, de};

    use super::dsar_verdict_label;

    pub fn serialize<S: Serializer>(verdict: &DsarVerdict, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(dsar_verdict_label(*verdict))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<DsarVerdict, D::Error> {
        let words = String::deserialize(from)?;
        [
            DsarVerdict::Erased,
            DsarVerdict::RetainedPii,
            DsarVerdict::ErasureRequestFailed,
            DsarVerdict::PreCheckNotFound,
            DsarVerdict::Unconfirmed,
        ]
        .into_iter()
        .find(|verdict| dsar_verdict_label(*verdict) == words)
        .ok_or_else(|| de::Error::custom(format!("unknown verdict '{words}'")))
    }
}

/// One checked URL: what it says about the erasure and why, then its two answers.
pub(super) fn endpoint_status_line(ep: &DsarSurfaceStatus) -> String {
    let status = |s: Option<u16>| s.map_or_else(|| "no answer".to_string(), |s| s.to_string());
    let before = match ep.pre_erasure_canary_found {
        None => "not read".to_string(),
        Some(true) => format!("{} with the marker", status(ep.pre_erasure_status)),
        Some(false) => format!("{} without the marker", status(ep.pre_erasure_status)),
    };
    let Some(result) = ep.result else {
        return format!("{}. Before: {before}.", ep.url);
    };
    let label = match result {
        DsarSurfaceResult::Kept => "Kept",
        DsarSurfaceResult::Gone => "Gone",
        DsarSurfaceResult::Unconfirmed => "Not confirmed",
        DsarSurfaceResult::Unproven => "Proves nothing",
    };
    format!(
        "{}: {label}, {}. Before: {before}. After: {}.",
        ep.url,
        ep.reason,
        status(ep.post_erasure_status)
    )
}

pub(super) fn dsar_verdict_tone(verdict: DsarVerdict) -> Tone {
    match verdict {
        DsarVerdict::Erased => Tone::Success,
        DsarVerdict::RetainedPii | DsarVerdict::ErasureRequestFailed => Tone::Danger,
        DsarVerdict::PreCheckNotFound | DsarVerdict::Unconfirmed => Tone::Warning,
    }
}

pub(super) fn control_status_label(status: &str) -> &str {
    match status {
        "evidenced" => "Evidenced",
        "attention_required" => "Needs attention",
        other => other,
    }
}

pub(super) fn control_status_tone(status: &str) -> Tone {
    match status {
        "evidenced" => Tone::Success,
        "attention_required" => Tone::Warning,
        _ => Tone::Neutral,
    }
}

pub(super) fn workflow_kind_label(kind: WorkflowNodeKind) -> &'static str {
    match kind {
        WorkflowNodeKind::PolicyLock => "Policy lock",
        WorkflowNodeKind::WhiteBoxCorrelate => "Lineage correlation",
        WorkflowNodeKind::ProtectScan => "Redaction guard",
        WorkflowNodeKind::BaselineDiff => "Tracker audit",
        WorkflowNodeKind::ApprovalGate => "Approval gate",
        WorkflowNodeKind::VerifyPoc => "Erasure check",
        WorkflowNodeKind::ExportReport => "Export pack",
        _ => "Stage",
    }
}

pub(super) fn workflow_risk_tone(risk: ActionRisk) -> Tone {
    match risk {
        ActionRisk::Passive => Tone::Success,
        ActionRisk::Active => Tone::Warning,
        ActionRisk::Intrusive => Tone::Danger,
    }
}

pub(super) fn workflow_risk_label(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "Passive",
        ActionRisk::Active => "Active",
        ActionRisk::Intrusive => "Intrusive",
    }
}

// ---- Main View ----------------------------------------------------------------------------

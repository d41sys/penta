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

use crate::App;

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
    pub fn key(self) -> &'static str {
        match self {
            Self::RopaMarkdown => "privacy.pack.ropa",
            Self::DpiaMarkdown => "privacy.pack.dpia",
            Self::RegulatoryJson => "privacy.pack.regulatory",
            Self::SafeHtml => "privacy.pack.html",
        }
    }
}

/// Why the erasure check's form does not make a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormError {
    Urls,
    Subject,
    Canary,
    ErasureUrl,
}

impl FormError {
    pub fn key(self) -> &'static str {
        match self {
            Self::Urls => "privacy.check.no_urls",
            Self::Subject => "privacy.check.no_subject",
            Self::Canary => "privacy.check.no_canary",
            Self::ErasureUrl => "privacy.check.no_url",
        }
    }
}

/// Parse newline-, space- or comma-separated verification URLs into a non-empty `Vec<String>`.
///
/// A comma separates two URLs only where the text after it carries a scheme (`://`), so a comma
/// inside a URL (`?fields=email,phone`) stays part of it.
pub fn parse_verify_urls(raw: &str) -> Result<Vec<String>, FormError> {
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
        return Err(FormError::Urls);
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
pub fn build_dsar_verify_config(draft: &DsarFormDraft<'_>) -> Result<DsarVerifyConfig, FormError> {
    let subject = draft.subject_id.trim();
    if subject.is_empty() {
        return Err(FormError::Subject);
    }
    let canary = draft.canary_marker.trim();
    if canary.is_empty() {
        return Err(FormError::Canary);
    }
    let url = draft.erasure_url.trim();
    if url.is_empty() {
        return Err(FormError::ErasureUrl);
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

pub(super) fn lineage_severity_key(sev: LineageSeverity) -> &'static str {
    match sev {
        LineageSeverity::Critical => "privacy.severity.critical",
        LineageSeverity::High => "privacy.severity.high",
        LineageSeverity::Medium => "privacy.severity.medium",
        LineageSeverity::Low => "privacy.severity.low",
    }
}

pub(super) fn audit_severity_tone(sev: AuditSeverity) -> Tone {
    match sev {
        AuditSeverity::Critical | AuditSeverity::High => Tone::Danger,
        AuditSeverity::Medium => Tone::Warning,
        AuditSeverity::Low | AuditSeverity::Info => Tone::Neutral,
    }
}

pub(super) fn audit_severity_key(sev: AuditSeverity) -> &'static str {
    match sev {
        AuditSeverity::Critical => "privacy.severity.critical",
        AuditSeverity::High => "privacy.severity.high",
        AuditSeverity::Medium => "privacy.severity.medium",
        AuditSeverity::Low => "privacy.severity.low",
        AuditSeverity::Info => "privacy.severity.info",
    }
}

pub(super) fn linddun_key(cat: LineageLinddunCategory) -> &'static str {
    match cat {
        LineageLinddunCategory::Linkability => "privacy.linddun.linkability",
        LineageLinddunCategory::Identifiability => "privacy.linddun.identifiability",
        LineageLinddunCategory::NonRepudiation => "privacy.linddun.non_repudiation",
        LineageLinddunCategory::Detectability => "privacy.linddun.detectability",
        LineageLinddunCategory::DisclosureOfInformation => "privacy.linddun.disclosure",
        LineageLinddunCategory::Unawareness => "privacy.linddun.unawareness",
        LineageLinddunCategory::NonCompliance => "privacy.linddun.non_compliance",
    }
}

pub(super) fn consent_basis_key(basis: ConsentBasis) -> &'static str {
    match basis {
        ConsentBasis::Unknown => "privacy.basis.unknown",
        ConsentBasis::None => "ui.none",
        ConsentBasis::ExplicitConsent => "privacy.basis.consent",
        ConsentBasis::Contract => "privacy.basis.contract",
        ConsentBasis::LegalObligation => "privacy.basis.legal_obligation",
        ConsentBasis::LegitimateInterest => "privacy.basis.legitimate_interest",
        ConsentBasis::Anonymized => "privacy.basis.anonymized",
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

pub(super) fn audit_category_key(cat: PrivacyFindingCategory) -> &'static str {
    match cat {
        PrivacyFindingCategory::PreConsentTrackerBeacon => "privacy.audit.tracker",
        PrivacyFindingCategory::PreConsentTrackingCookie => "privacy.audit.cookie",
        PrivacyFindingCategory::UrlQueryPiiLeak => "privacy.audit.url_pii",
        PrivacyFindingCategory::RefererPiiLeak => "privacy.audit.referer_pii",
        PrivacyFindingCategory::FingerprintingTelemetry => "privacy.audit.fingerprinting",
        PrivacyFindingCategory::QuasiIdentifierReidentification => "privacy.audit.quasi",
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

pub(super) fn dsar_verdict_key(verdict: DsarVerdict) -> &'static str {
    match verdict {
        DsarVerdict::Erased => "privacy.verdict.erased",
        DsarVerdict::RetainedPii => "privacy.verdict.retained",
        DsarVerdict::ErasureRequestFailed => "privacy.verdict.failed",
        DsarVerdict::PreCheckNotFound => "privacy.verdict.not_found",
        DsarVerdict::Unconfirmed => "privacy.verdict.unconfirmed",
    }
}

/// A saved check holds its verdict as the English words for it.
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
pub(super) fn endpoint_status_line(app: &App, ep: &DsarSurfaceStatus) -> String {
    let status =
        |s: Option<u16>| s.map_or_else(|| app.text("privacy.check.no_answer"), |s| s.to_string());
    let before = match ep.pre_erasure_canary_found {
        None => app.text("privacy.check.not_read"),
        Some(true) => app.format(
            "privacy.check.with_marker",
            &[("status", &status(ep.pre_erasure_status))],
        ),
        Some(false) => app.format(
            "privacy.check.without_marker",
            &[("status", &status(ep.pre_erasure_status))],
        ),
    };
    let Some(result) = ep.result else {
        return app.format(
            "privacy.check.line_before",
            &[("url", &ep.url), ("before", &before)],
        );
    };
    let label = app.text(match result {
        DsarSurfaceResult::Kept => "privacy.check.kept",
        DsarSurfaceResult::Gone => "privacy.check.gone",
        DsarSurfaceResult::Unconfirmed => "privacy.verdict.unconfirmed",
        DsarSurfaceResult::Unproven => "privacy.check.unproven",
    });
    app.format(
        "privacy.check.line",
        &[
            ("url", &ep.url),
            ("result", &label),
            ("reason", &ep.reason),
            ("before", &before),
            ("after", &status(ep.post_erasure_status)),
        ],
    )
}

pub(super) fn dsar_verdict_tone(verdict: DsarVerdict) -> Tone {
    match verdict {
        DsarVerdict::Erased => Tone::Success,
        DsarVerdict::RetainedPii | DsarVerdict::ErasureRequestFailed => Tone::Danger,
        DsarVerdict::PreCheckNotFound | DsarVerdict::Unconfirmed => Tone::Warning,
    }
}

/// The key of a control's status; a status this pane does not know is shown as it is.
pub(super) fn control_status_key(status: &str) -> Option<&'static str> {
    match status {
        "evidenced" => Some("privacy.control.evidenced"),
        "attention_required" => Some("privacy.control.attention"),
        _ => None,
    }
}

pub(super) fn control_status_tone(status: &str) -> Tone {
    match status {
        "evidenced" => Tone::Success,
        "attention_required" => Tone::Warning,
        _ => Tone::Neutral,
    }
}

pub(super) fn workflow_kind_key(kind: WorkflowNodeKind) -> &'static str {
    match kind {
        WorkflowNodeKind::PolicyLock => "privacy.stage.policy_lock",
        WorkflowNodeKind::WhiteBoxCorrelate => "privacy.stage.lineage",
        WorkflowNodeKind::ProtectScan => "privacy.stage.redaction",
        WorkflowNodeKind::BaselineDiff => "privacy.stage.tracker_audit",
        WorkflowNodeKind::ApprovalGate => "privacy.stage.approval",
        WorkflowNodeKind::VerifyPoc => "privacy.erasure_check",
        WorkflowNodeKind::ExportReport => "privacy.stage.export",
        _ => "privacy.stage.other",
    }
}

pub(super) fn workflow_risk_tone(risk: ActionRisk) -> Tone {
    match risk {
        ActionRisk::Passive => Tone::Success,
        ActionRisk::Active => Tone::Warning,
        ActionRisk::Intrusive => Tone::Danger,
    }
}

pub(super) fn workflow_risk_key(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "privacy.risk.passive",
        ActionRisk::Active => "privacy.risk.active",
        ActionRisk::Intrusive => "privacy.risk.intrusive",
    }
}

// ---- Main View ----------------------------------------------------------------------------

//! Words and tones for what the tools report.

use super::*;

pub(super) fn policy_severity_tone(sev: PolicySeverity) -> Tone {
    match sev {
        PolicySeverity::Critical | PolicySeverity::High => Tone::Danger,
        PolicySeverity::Medium => Tone::Warning,
        PolicySeverity::Low | PolicySeverity::Info => Tone::Neutral,
    }
}

pub(super) fn policy_severity_label(sev: PolicySeverity) -> &'static str {
    match sev {
        PolicySeverity::Critical => "Critical",
        PolicySeverity::High => "High",
        PolicySeverity::Medium => "Medium",
        PolicySeverity::Low => "Low",
        PolicySeverity::Info => "Info",
    }
}

pub(super) fn audit_domain_label(domain: AuditDomain) -> &'static str {
    match domain {
        AuditDomain::PolicyAsCode => "Policy as code",
        AuditDomain::Sspm => "SSPM",
        AuditDomain::DeviceTrust => "Device trust",
    }
}

pub(super) fn drift_kind_tone(kind: ControlDriftKind) -> Tone {
    match kind {
        ControlDriftKind::Regressed => Tone::Danger,
        ControlDriftKind::Improved => Tone::Success,
        ControlDriftKind::Added => Tone::Neutral,
        ControlDriftKind::Removed | ControlDriftKind::StatusChanged => Tone::Warning,
    }
}

pub(super) fn drift_kind_label(kind: ControlDriftKind) -> &'static str {
    match kind {
        ControlDriftKind::Regressed => "Regressed",
        ControlDriftKind::Improved => "Improved",
        ControlDriftKind::StatusChanged => "Changed",
        ControlDriftKind::Added => "Added",
        ControlDriftKind::Removed => "Removed",
    }
}

pub(super) fn tprm_status_tone(status: QuestionnaireAnswerStatus) -> Tone {
    match status {
        QuestionnaireAnswerStatus::Evidenced => Tone::Success,
        QuestionnaireAnswerStatus::PartiallyEvidenced => Tone::Warning,
        QuestionnaireAnswerStatus::NotEvidenced => Tone::Danger,
    }
}

pub(super) fn gap_priority_tone(priority: &str) -> Tone {
    match priority {
        "critical" | "high" => Tone::Danger,
        "medium" => Tone::Warning,
        _ => Tone::Neutral,
    }
}

/// A title-case label the product returns (`"Partially Evidenced"`), in sentence case.
pub(super) fn words(label: &str) -> String {
    ui::text::capitalize(&label.to_lowercase())
}

pub(super) fn retest_status_tone(status: RetestStatus) -> Tone {
    match status {
        RetestStatus::VerifiedFixed => Tone::Success,
        RetestStatus::PartiallyMitigated => Tone::Warning,
        RetestStatus::StillOpen => Tone::Danger,
        RetestStatus::AcceptedRisk => Tone::Neutral,
    }
}

pub(super) fn workflow_kind_label(kind: WorkflowNodeKind) -> &'static str {
    match kind {
        WorkflowNodeKind::PolicyLock => "Policy lock",
        WorkflowNodeKind::WhiteBoxCorrelate => "Policy audit",
        WorkflowNodeKind::BaselineDiff => "SSPM baseline",
        WorkflowNodeKind::ProtectScan => "Redaction guard",
        WorkflowNodeKind::ExportReport => "GRC attestation",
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

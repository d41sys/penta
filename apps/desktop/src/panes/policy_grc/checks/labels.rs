//! Words and tones for what the tools report.

use super::*;

pub(super) fn policy_severity_tone(sev: PolicySeverity) -> Tone {
    match sev {
        PolicySeverity::Critical | PolicySeverity::High => Tone::Danger,
        PolicySeverity::Medium => Tone::Warning,
        PolicySeverity::Low | PolicySeverity::Info => Tone::Neutral,
    }
}

pub(super) fn policy_severity_key(sev: PolicySeverity) -> &'static str {
    match sev {
        PolicySeverity::Critical => "findings.severity.critical",
        PolicySeverity::High => "findings.severity.high",
        PolicySeverity::Medium => "findings.severity.medium",
        PolicySeverity::Low => "findings.severity.low",
        PolicySeverity::Info => "findings.severity.info",
    }
}

pub(super) fn audit_domain_key(domain: AuditDomain) -> &'static str {
    match domain {
        AuditDomain::PolicyAsCode => "policy.domain.code",
        AuditDomain::Sspm => "policy.domain.sspm",
        AuditDomain::DeviceTrust => "policy.domain.device",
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

pub(super) fn drift_kind_key(kind: ControlDriftKind) -> &'static str {
    match kind {
        ControlDriftKind::Regressed => "policy.drift.regressed",
        ControlDriftKind::Improved => "policy.drift.improved",
        ControlDriftKind::StatusChanged => "policy.drift.changed",
        ControlDriftKind::Added => "policy.drift.added",
        ControlDriftKind::Removed => "policy.drift.removed",
    }
}

/// The key of a control's status, as the start of a sentence says it.
pub(super) fn control_status_key(status: ControlStatus) -> &'static str {
    match status {
        ControlStatus::Pass => "policy.result.pass",
        ControlStatus::Fail => "policy.result.fail",
        ControlStatus::Partial => "policy.status.partial",
        ControlStatus::NotApplicable => "policy.status.not_applicable",
        ControlStatus::NotEvidenced => "policy.result.not_evidenced",
    }
}

/// [`control_status_key`] in the middle of a sentence.
pub(super) fn control_status_low_key(status: ControlStatus) -> &'static str {
    match status {
        ControlStatus::Pass => "policy.result.low_pass",
        ControlStatus::Fail => "policy.result.low_fail",
        ControlStatus::Partial => "policy.result.low_partial",
        ControlStatus::NotApplicable => "policy.result.low_not_applicable",
        ControlStatus::NotEvidenced => "policy.result.low_not_evidenced",
    }
}

pub(super) fn tprm_status_key(status: QuestionnaireAnswerStatus) -> &'static str {
    match status {
        QuestionnaireAnswerStatus::Evidenced => "policy.control.evidenced_status",
        QuestionnaireAnswerStatus::PartiallyEvidenced => "policy.result.partly_evidenced",
        QuestionnaireAnswerStatus::NotEvidenced => "policy.result.not_evidenced",
    }
}

pub(super) fn retest_status_key(status: RetestStatus) -> &'static str {
    match status {
        RetestStatus::VerifiedFixed => "policy.retest.verified_fixed",
        RetestStatus::PartiallyMitigated => "policy.retest.partially_mitigated",
        RetestStatus::StillOpen => "policy.retest.still_open",
        RetestStatus::AcceptedRisk => "policy.retest.accepted_risk",
    }
}

/// The word for a gap's priority; `None` for one the scorecard does not give.
pub(super) fn gap_priority_key(priority: &str) -> Option<&'static str> {
    match priority {
        "critical" => Some("findings.severity.critical"),
        "high" => Some("findings.severity.high"),
        "medium" => Some("findings.severity.medium"),
        "low" => Some("findings.severity.low"),
        _ => None,
    }
}

pub(super) fn scenario_key(scenario: AceScenarioKind) -> &'static str {
    match scenario {
        AceScenarioKind::RateLimit => "policy.ace.name_rate",
        AceScenarioKind::AntiScraping => "policy.ace.name_scraping",
        AceScenarioKind::CredentialLockout => "policy.ace.name_lockout",
        AceScenarioKind::BusinessLogicReplay => "policy.ace.name_replay",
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

pub(super) fn retest_status_tone(status: RetestStatus) -> Tone {
    match status {
        RetestStatus::VerifiedFixed => Tone::Success,
        RetestStatus::PartiallyMitigated => Tone::Warning,
        RetestStatus::StillOpen => Tone::Danger,
        RetestStatus::AcceptedRisk => Tone::Neutral,
    }
}

pub(super) fn workflow_kind_key(kind: WorkflowNodeKind) -> &'static str {
    match kind {
        WorkflowNodeKind::PolicyLock => "policy.node.lock",
        WorkflowNodeKind::WhiteBoxCorrelate => "policy.node.audit",
        WorkflowNodeKind::BaselineDiff => "policy.node.baseline",
        WorkflowNodeKind::ProtectScan => "policy.node.redaction",
        WorkflowNodeKind::ExportReport => "policy.node.attestation",
        _ => "policy.node.stage",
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
        ActionRisk::Passive => "policy.risk.passive",
        ActionRisk::Active => "policy.risk.active",
        ActionRisk::Intrusive => "policy.risk.intrusive",
    }
}

// ---- Main View ----------------------------------------------------------------------------

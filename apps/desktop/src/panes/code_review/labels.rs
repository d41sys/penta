//! Words, tones and small formatting helpers shared by the sections.

use super::*;

/// The most characters of a file name, rule id or tool name shown.
const IDENT_MAX: usize = 240;

/// A file name, rule id or tool name as shown: they come from a repository or an imported
/// report, so controls, line breaks and invisible characters are made visible.
pub(super) fn ident(s: &str) -> String {
    pty::sanitize_identifier(s, IDENT_MAX)
}

pub(super) fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

/// "N shown", or "CAP of N shown" when a list draws only its first `cap` rows.
pub(super) fn shown_caption(total: usize, cap: usize) -> String {
    if total > cap {
        crate::i18n::format("code.shown.capped", &[("cap", &cap), ("total", &total)])
    } else {
        crate::i18n::format("code.shown.all", &[("total", &total)])
    }
}

pub(super) fn status_key(status: CodeReviewStatus) -> &'static str {
    match status {
        CodeReviewStatus::Unreviewed => "code.coverage.unreviewed",
        CodeReviewStatus::InReview => "code.coverage.in_review",
        CodeReviewStatus::Clean => "code.coverage.clean",
        CodeReviewStatus::Flagged => "code.coverage.flagged",
    }
}

/// A severity as it is kept (`"high"`), as a word.
pub(super) fn severity_word(severity: &str) -> String {
    let lower = severity.to_lowercase();
    let key = match lower.as_str() {
        "critical" => "findings.severity.critical",
        "high" => "findings.severity.high",
        "medium" => "findings.severity.medium",
        "low" => "findings.severity.low",
        "info" => "findings.severity.info",
        _ => return ui::text::capitalize(&lower),
    };
    crate::i18n::text(key)
}

pub(super) fn engine_key(engine: domain::review::Engine) -> &'static str {
    use domain::review::Engine;
    match engine {
        Engine::Builtin => "code.engine.builtin",
        Engine::Opengrep => "code.engine.opengrep",
        Engine::Sarif => "code.engine.sarif",
        Engine::Agent => "code.engine.agent",
    }
}

pub(super) fn dismiss_reason_key(reason: domain::review::DismissReason) -> &'static str {
    use domain::review::DismissReason;
    match reason {
        DismissReason::FalsePositive => "code.reason.false_positive",
        DismissReason::UsedInTests => "code.reason.used_in_tests",
        DismissReason::WontFix => "code.reason.wont_fix",
        DismissReason::AcceptedRisk => "code.reason.accepted_risk",
    }
}

pub(super) fn next_review_status(status: CodeReviewStatus) -> CodeReviewStatus {
    match status {
        CodeReviewStatus::Unreviewed => CodeReviewStatus::InReview,
        CodeReviewStatus::InReview => CodeReviewStatus::Clean,
        CodeReviewStatus::Clean => CodeReviewStatus::Flagged,
        CodeReviewStatus::Flagged => CodeReviewStatus::Unreviewed,
    }
}

pub(super) fn hotspot_score_tone(score: u8) -> Tone {
    if score >= 85 {
        Tone::Danger
    } else if score >= 65 {
        Tone::Warning
    } else {
        Tone::Neutral
    }
}

pub(super) fn hotspot_score_severity(score: u8) -> &'static str {
    if score >= 85 {
        "critical"
    } else if score >= 70 {
        "high"
    } else if score >= 50 {
        "medium"
    } else {
        "low"
    }
}

pub(super) fn severity_to_index(sev: &str) -> usize {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 2,
    }
}

pub(super) fn triage_severity_tone(sev: TriageSeverity) -> Tone {
    match sev {
        TriageSeverity::Critical | TriageSeverity::High => Tone::Danger,
        TriageSeverity::Medium => Tone::Warning,
        TriageSeverity::Low => Tone::Neutral,
        TriageSeverity::Info => Tone::Neutral,
    }
}

pub(super) fn priority_tier_tone(tier: PriorityTier) -> Tone {
    match tier {
        PriorityTier::P0Critical => Tone::Danger,
        PriorityTier::P1High => Tone::Warning,
        PriorityTier::P2Medium => Tone::Neutral,
        PriorityTier::P3Low => Tone::Neutral,
    }
}

/// An SLA status in words, sentence case and short enough for its tag.
pub(super) fn sla_words(status: SlaStatus) -> String {
    use crate::i18n::{format, text};
    match status {
        SlaStatus::OnTrack => text("code.sla.on_track"),
        SlaStatus::DueSoon { days_remaining } => {
            format("code.sla.due_in", &[("days", &days_remaining)])
        }
        SlaStatus::Breached { overdue_days } => {
            format("code.sla.overdue", &[("days", &overdue_days)])
        }
        SlaStatus::Stale { days_since_update } => {
            format("code.sla.stale", &[("days", &days_since_update)])
        }
    }
}

pub(super) fn sla_status_tone(status: SlaStatus) -> Tone {
    match status {
        SlaStatus::OnTrack => Tone::Success,
        SlaStatus::DueSoon { .. } => Tone::Warning,
        SlaStatus::Breached { .. } => Tone::Danger,
        SlaStatus::Stale { .. } => Tone::Warning,
    }
}

pub(super) fn threat_severity_tone(sev: ThreatSeverity) -> Tone {
    match sev {
        ThreatSeverity::Critical | ThreatSeverity::High => Tone::Danger,
        ThreatSeverity::Medium => Tone::Warning,
        ThreatSeverity::Low => Tone::Neutral,
    }
}

pub(super) fn category_key(cat: HotspotCategory) -> &'static str {
    match cat {
        HotspotCategory::AuthRbac => "code.category.auth",
        HotspotCategory::RouteHandler => "code.category.route",
        HotspotCategory::Crypto => "code.category.crypto",
        HotspotCategory::SqlSink => "code.category.sql",
        HotspotCategory::ShellSink => "code.category.shell",
        HotspotCategory::Deserialization => "code.category.deser",
        HotspotCategory::IaC => "code.category.iac",
        HotspotCategory::Dependency => "code.category.deps",
        HotspotCategory::SecretPattern => "code.category.secret",
    }
}

pub(super) const ALL_HOTSPOT_CATEGORIES: [HotspotCategory; 9] = [
    HotspotCategory::SqlSink,
    HotspotCategory::ShellSink,
    HotspotCategory::AuthRbac,
    HotspotCategory::Deserialization,
    HotspotCategory::SecretPattern,
    HotspotCategory::Crypto,
    HotspotCategory::RouteHandler,
    HotspotCategory::IaC,
    HotspotCategory::Dependency,
];

pub(super) fn sink_kind_from_index(idx: usize) -> VariantSinkKind {
    match idx {
        0 => VariantSinkKind::SqlInjection,
        1 => VariantSinkKind::ShellCommandInjection,
        2 => VariantSinkKind::SsrfFetch,
        3 => VariantSinkKind::UnsafeDeserialization,
        4 => VariantSinkKind::MissingAuthMiddleware,
        _ => VariantSinkKind::CustomSnippet,
    }
}

pub(super) fn file_change_key(kind: FileChangeKind) -> (&'static str, Tone) {
    match kind {
        FileChangeKind::Added => ("code.change.added", Tone::Success),
        FileChangeKind::Modified => ("code.change.modified", Tone::Neutral),
        FileChangeKind::Deleted => ("code.change.deleted", Tone::Danger),
        FileChangeKind::Renamed => ("code.change.renamed", Tone::Warning),
    }
}

// ---- Main View ----------------------------------------------------------------------------

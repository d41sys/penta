//! Words, tones and small formatting helpers shared by the sections.

use super::*;

/// The most characters of a file name, rule id or tool name shown.
const IDENT_MAX: usize = 240;

/// A file name, rule id or tool name as shown: they come from a repository or an imported
/// report, so controls, line breaks and invisible characters are made visible.
pub(super) fn ident(s: &str) -> String {
    ui::text::sanitize_identifier(s, IDENT_MAX)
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
        format!("{cap} of {total} shown")
    } else {
        format!("{total} shown")
    }
}

pub(super) fn status_label(status: CodeReviewStatus) -> &'static str {
    match status {
        CodeReviewStatus::Unreviewed => "Unreviewed",
        CodeReviewStatus::InReview => "In review",
        CodeReviewStatus::Clean => "Clean",
        CodeReviewStatus::Flagged => "Flagged",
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
    match status {
        SlaStatus::OnTrack => "On track".to_string(),
        SlaStatus::DueSoon { days_remaining } => format!("Due in {days_remaining}d"),
        SlaStatus::Breached { overdue_days } => format!("{overdue_days}d overdue"),
        SlaStatus::Stale { days_since_update } => format!("Stale {days_since_update}d"),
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

pub(super) fn category_label(cat: HotspotCategory) -> &'static str {
    match cat {
        HotspotCategory::AuthRbac => "Auth/RBAC",
        HotspotCategory::RouteHandler => "Route",
        HotspotCategory::Crypto => "Crypto",
        HotspotCategory::SqlSink => "SQL Sink",
        HotspotCategory::ShellSink => "Shell Sink",
        HotspotCategory::Deserialization => "Deser",
        HotspotCategory::IaC => "IaC",
        HotspotCategory::Dependency => "Deps",
        HotspotCategory::SecretPattern => "Secret",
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

pub(super) fn file_change_label(kind: FileChangeKind) -> (&'static str, Tone) {
    match kind {
        FileChangeKind::Added => ("Added", Tone::Success),
        FileChangeKind::Modified => ("Modified", Tone::Neutral),
        FileChangeKind::Deleted => ("Deleted", Tone::Danger),
        FileChangeKind::Renamed => ("Renamed", Tone::Warning),
    }
}

// ---- Main View ----------------------------------------------------------------------------

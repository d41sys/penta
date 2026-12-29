//! The catalog keys of a finding's severity, lane and triage state, for every pane that shows
//! one. The domain's own labels also write the exported reports, which stay English.

use domain::FindingLane;

use super::model::severity_bucket;

/// The word for a stored severity; anything off the scale reads as info.
pub fn severity_key(severity: &str) -> &'static str {
    match severity_bucket(severity) {
        0 => "findings.severity.critical",
        1 => "findings.severity.high",
        2 => "findings.severity.medium",
        3 => "findings.severity.low",
        _ => "findings.severity.info",
    }
}

/// The word for a verdict, as `domain::finding_verdict_label` says it in English.
pub fn verdict_key(label: &str) -> &'static str {
    match label {
        "Duplicate" => "findings.state.duplicate",
        "Fixed" => "findings.state.fixed",
        "False positive" => "findings.state.false_positive",
        "Accepted risk" => "findings.state.accepted_risk",
        "Ignored" => "findings.state.ignored",
        "Won't fix" => "findings.state.wont_fix",
        "Closed" => "findings.state.closed",
        "Not exploitable" => "findings.lane.refuted",
        "Exploited" => "findings.lane.exploited",
        "Confirmed" => "findings.state.confirmed",
        "Dismissed" => "findings.state.dismissed",
        _ => "findings.state.new",
    }
}

/// The word for a lane, as [`FindingLane::label`] says it in English.
pub const fn lane_key(lane: FindingLane) -> &'static str {
    match lane {
        FindingLane::Candidate => "findings.lane.candidate",
        FindingLane::Exploited => "findings.lane.exploited",
        FindingLane::Refuted => "findings.lane.refuted",
    }
}

/// The word for a stored triage state, as `domain::triage_label` says it in English.
pub fn triage_key(status: &str) -> &'static str {
    match status.trim().to_ascii_lowercase().as_str() {
        "confirmed" => "findings.state.confirmed",
        "false_positive" => "findings.state.false_positive",
        "fixed" => "findings.state.fixed",
        "duplicate" => "findings.state.duplicate",
        "ignored" => "findings.state.ignored",
        "wont_fix" => "findings.state.wont_fix",
        "accepted_risk" => "findings.state.accepted_risk",
        _ => "findings.state.new",
    }
}

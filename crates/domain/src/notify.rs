//! Severity ranking.

fn parse_severity_rank(sev: &str) -> Option<u8> {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(4),
        "high" => Some(3),
        "medium" => Some(2),
        "low" => Some(1),
        "info" | "informational" => Some(0),
        _ => None,
    }
}

/// Rank severities; an unknown one ranks lowest.
#[must_use]
pub fn severity_rank(sev: &str) -> u8 {
    parse_severity_rank(sev).unwrap_or(0)
}

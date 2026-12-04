//! Upper intelligence layer: 2-phase planner, Minimal Mentor Lens, PoC verifier, and ACP client.

/// Compact inline learning card surfaced by the Mentor Lens beside every agent step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MentorCard {
    pub title: String,
    pub what: String,
    pub why_now: String,
    /// Command pasted into the built-in terminal (never auto-executed) so beginners learn by doing.
    pub try_in_terminal: Option<String>,
}

/// Supported external Agent Client Protocol (ACP) adapters (bring your existing subscription).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpProvider {
    ClaudeCode,
    Codex,
    GitHubCopilot,
}

/// Proof-of-Concept lifecycle ensuring zero unverified findings are promoted automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingStage {
    Candidate,
    Verified,
    Dismissed,
}

impl FindingStage {
    /// Promote a candidate finding to verified only when a standalone replay PoC succeeded.
    #[must_use]
    pub const fn promote_if_replayed(self, poc_passed: bool) -> Self {
        match (self, poc_passed) {
            (Self::Candidate, true) => Self::Verified,
            (other, _) => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_finding_requires_passing_poc_before_verification() {
        assert_eq!(
            FindingStage::Candidate.promote_if_replayed(false),
            FindingStage::Candidate
        );
        assert_eq!(
            FindingStage::Candidate.promote_if_replayed(true),
            FindingStage::Verified
        );
    }
}

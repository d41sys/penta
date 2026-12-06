//! Anti-polling loop detector & stagnation guardrails inspired by ARTEX (`agent/antipoll.go`).
//!
//! Detects repetitive identical tool invocations or A-B-A-B oscillation and emits a concise
//! steering nudge so autonomous runs never burn token budgets polling unchanged state.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Default number of consecutive zero-progress turns before `StagnationDetector` triggers.
pub const DEFAULT_STAGNATION_THRESHOLD: usize = 4;

/// Snapshot of measurable assessment progress across workspace ledgers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressSnapshot {
    pub findings_count: usize,
    pub hypotheses_count: usize,
    pub coverage_count: usize,
    pub unique_endpoints_count: usize,
}

impl ProgressSnapshot {
    #[must_use]
    pub const fn new(
        findings_count: usize,
        hypotheses_count: usize,
        coverage_count: usize,
        unique_endpoints_count: usize,
    ) -> Self {
        Self {
            findings_count,
            hypotheses_count,
            coverage_count,
            unique_endpoints_count,
        }
    }

    #[must_use]
    pub const fn has_advanced_over(self, previous: Self) -> bool {
        self.findings_count > previous.findings_count
            || self.hypotheses_count > previous.hypotheses_count
            || self.coverage_count > previous.coverage_count
            || self.unique_endpoints_count > previous.unique_endpoints_count
    }
}

/// Tracks consecutive turns where `(findings, hypotheses, coverage, unique_endpoints)`
/// do not advance and emits a structured redirect directive after `threshold` stagnant turns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagnationDetector {
    threshold: usize,
    stagnant_turns: usize,
    last_snapshot: ProgressSnapshot,
}

impl Default for StagnationDetector {
    fn default() -> Self {
        Self::new(DEFAULT_STAGNATION_THRESHOLD)
    }
}

impl StagnationDetector {
    #[must_use]
    pub fn new(threshold: usize) -> Self {
        Self::with_baseline(threshold, ProgressSnapshot::default())
    }

    #[must_use]
    pub fn with_baseline(threshold: usize, baseline: ProgressSnapshot) -> Self {
        Self {
            threshold: threshold.max(1),
            stagnant_turns: 0,
            last_snapshot: baseline,
        }
    }

    #[must_use]
    pub const fn threshold(&self) -> usize {
        self.threshold
    }

    #[must_use]
    pub const fn stagnant_turns(&self) -> usize {
        self.stagnant_turns
    }

    pub fn reset(&mut self) {
        self.stagnant_turns = 0;
    }

    /// Observe raw progress counters at the end of a turn.
    /// Returns a structured redirect directive once `threshold` consecutive turns make no progress.
    pub fn observe(
        &mut self,
        findings_count: usize,
        hypotheses_count: usize,
        coverage_count: usize,
        unique_endpoints_count: usize,
    ) -> Option<String> {
        self.observe_snapshot(ProgressSnapshot::new(
            findings_count,
            hypotheses_count,
            coverage_count,
            unique_endpoints_count,
        ))
    }

    /// Observe a `ProgressSnapshot` at the end of a turn.
    pub fn observe_snapshot(&mut self, snapshot: ProgressSnapshot) -> Option<String> {
        if snapshot.has_advanced_over(self.last_snapshot) {
            self.last_snapshot = snapshot;
            self.stagnant_turns = 0;
            return None;
        }

        self.stagnant_turns = self.stagnant_turns.saturating_add(1);
        if self.stagnant_turns >= self.threshold {
            return Some(format!(
                "Stagnation guardrail (stagnant_turns={}/{}, findings={}, hypotheses={}, coverage={}, unique_endpoints={}): \
                 no new findings, hypotheses, coverage entries, or unique endpoints were recorded. \
                 Pivot strategy immediately: test a different endpoint or authorization boundary, \
                 record coverage with `record_coverage`, update/close open hypotheses, or wrap up and report your final assessment.",
                self.stagnant_turns,
                self.threshold,
                snapshot.findings_count,
                snapshot.hypotheses_count,
                snapshot.coverage_count,
                snapshot.unique_endpoints_count,
            ));
        }

        None
    }
}

#[derive(Debug, Default)]
pub struct AntiPollDetector {
    recent: VecDeque<String>,
    max_window: usize,
}

impl AntiPollDetector {
    #[must_use]
    pub fn new(max_window: usize) -> Self {
        Self {
            recent: VecDeque::with_capacity(max_window.max(6)),
            max_window: max_window.max(6),
        }
    }

    /// Record a tool invocation signature (`name + canonical args`) and return a corrective
    /// steering warning if a polling or oscillation loop is detected.
    pub fn observe(&mut self, tool_name: &str, canonical_args: &str) -> Option<String> {
        let sig = format!("{tool_name}:{canonical_args}");
        if self.recent.len() >= self.max_window {
            self.recent.pop_front();
        }
        self.recent.push_back(sig.clone());

        let len = self.recent.len();
        // 3 consecutive identical calls
        if len >= 3
            && self.recent[len - 1] == sig
            && self.recent[len - 2] == sig
            && self.recent[len - 3] == sig
        {
            return Some(format!(
                "Anti-poll guardrail: '{tool_name}' was called 3 times in a row with identical arguments. Pivot to a new hypothesis, inspect a different endpoint, or conclude."
            ));
        }

        // A-B-A-B oscillation
        if len >= 4
            && self.recent[len - 1] == self.recent[len - 3]
            && self.recent[len - 2] == self.recent[len - 4]
            && self.recent[len - 1] != self.recent[len - 2]
        {
            return Some(
                "Anti-poll guardrail: detected alternating A-B-A-B tool loop. Change strategy or record coverage and stop."
                    .to_string(),
            );
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_consecutive_repeats_and_ab_oscillation() {
        let mut d = AntiPollDetector::new(8);
        assert!(d.observe("list_assets", "{}").is_none());
        assert!(d.observe("list_assets", "{}").is_none());
        assert!(d.observe("list_assets", "{}").is_some());

        let mut d2 = AntiPollDetector::new(8);
        assert!(d2.observe("http_request", "a").is_none());
        assert!(d2.observe("search_traffic", "b").is_none());
        assert!(d2.observe("http_request", "a").is_none());
        assert!(d2.observe("search_traffic", "b").is_some());
    }

    #[test]
    fn stagnation_detector_triggers_at_threshold_and_resets_on_progress() {
        let mut detector = StagnationDetector::default();
        assert_eq!(detector.threshold(), DEFAULT_STAGNATION_THRESHOLD);

        assert!(detector.observe(0, 0, 0, 0).is_none());
        assert!(detector.observe(0, 0, 0, 0).is_none());
        assert!(detector.observe(0, 0, 0, 0).is_none());
        let redirect = detector.observe(0, 0, 0, 0);
        assert!(redirect.is_some());
        if let Some(msg) = redirect {
            assert!(msg.contains("Stagnation guardrail"));
            assert!(msg.contains("stagnant_turns=4/4"));
        }

        // Progress on any single metric resets stagnant turns
        assert!(detector.observe(0, 1, 0, 0).is_none());
        assert_eq!(detector.stagnant_turns(), 0);

        // Progress on unique_endpoints also resets
        assert!(detector.observe(0, 1, 0, 0).is_none());
        assert!(detector.observe(0, 1, 0, 1).is_none());
        assert_eq!(detector.stagnant_turns(), 0);
    }
}

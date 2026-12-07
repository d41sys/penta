//! Anti-polling loop detector & stagnation guardrails inspired by ARTEX (`agent/antipoll.go`).
//!
//! Detects repetitive identical tool invocations (after JSON key/whitespace canonicalization),
//! A-B-A-B period-2 oscillation, and A-B-C-A-B-C period-3 oscillation, escalating repeated
//! warnings so autonomous runs never burn token budgets polling unchanged state.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const DEFAULT_ESCALATION_THRESHOLD: u32 = 3;

/// Default number of consecutive zero-progress turns before `StagnationDetector` triggers.
pub const DEFAULT_STAGNATION_THRESHOLD: usize = 4;

/// Canonicalize JSON arguments (recursively sorted object keys, compact serialization with
/// insignificant whitespace stripped). Falls back to trimmed string for non-JSON inputs.
#[must_use]
pub fn canonicalize_json_args(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(val) => {
            let normalized = canonicalize_value(&val);
            serde_json::to_string(&normalized).unwrap_or_else(|_| raw.trim().to_string())
        }
        Err(_) => raw.trim().to_string(),
    }
}

fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> = map
                .iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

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

#[derive(Debug)]
pub struct AntiPollDetector {
    recent: VecDeque<String>,
    max_window: usize,
    consecutive_warnings: u32,
    escalation_threshold: u32,
}

impl Default for AntiPollDetector {
    fn default() -> Self {
        Self::new(8)
    }
}

impl AntiPollDetector {
    #[must_use]
    pub fn new(max_window: usize) -> Self {
        let cap = max_window.max(6);
        Self {
            recent: VecDeque::with_capacity(cap),
            max_window: cap,
            consecutive_warnings: 0,
            escalation_threshold: DEFAULT_ESCALATION_THRESHOLD,
        }
    }

    #[must_use]
    pub fn with_escalation_threshold(mut self, threshold: u32) -> Self {
        self.escalation_threshold = threshold.max(1);
        self
    }

    #[must_use]
    pub const fn consecutive_warnings(&self) -> u32 {
        self.consecutive_warnings
    }

    #[must_use]
    pub const fn is_escalated(&self) -> bool {
        self.consecutive_warnings >= self.escalation_threshold
    }

    /// Record a tool invocation signature (`name + canonicalized args`) and return a corrective
    /// steering warning (escalating after repeated consecutive violations) if a polling or
    /// oscillation loop is detected.
    pub fn observe(&mut self, tool_name: &str, raw_args: &str) -> Option<String> {
        let canonical = canonicalize_json_args(raw_args);
        let sig = format!("{tool_name}:{canonical}");
        if self.recent.len() >= self.max_window {
            self.recent.pop_front();
        }
        self.recent.push_back(sig.clone());

        let len = self.recent.len();
        let base_warning = if len >= 3
            && self.recent[len - 1] == sig
            && self.recent[len - 2] == sig
            && self.recent[len - 3] == sig
        {
            Some(format!(
                "Anti-poll guardrail: '{tool_name}' was called 3 times in a row with identical arguments. Pivot to a new hypothesis, inspect a different endpoint, or conclude."
            ))
        } else if len >= 4
            && self.recent[len - 1] == self.recent[len - 3]
            && self.recent[len - 2] == self.recent[len - 4]
            && self.recent[len - 1] != self.recent[len - 2]
        {
            Some(
                "Anti-poll guardrail: detected alternating A-B-A-B tool loop. Change strategy or record coverage and stop."
                    .to_string(),
            )
        } else if len >= 6
            && self.recent[len - 1] == self.recent[len - 4]
            && self.recent[len - 2] == self.recent[len - 5]
            && self.recent[len - 3] == self.recent[len - 6]
            && !(self.recent[len - 1] == self.recent[len - 2]
                && self.recent[len - 2] == self.recent[len - 3])
        {
            Some(
                "Anti-poll guardrail: detected repeating A-B-C-A-B-C period-3 tool oscillation. Break the cycle, record coverage, or conclude."
                    .to_string(),
            )
        } else {
            None
        };

        match base_warning {
            Some(msg) => {
                self.consecutive_warnings = self.consecutive_warnings.saturating_add(1);
                if self.is_escalated() {
                    Some(format!(
                        "[ESCALATED x{}] {msg} STOP repeating tool calls immediately and produce your final summary.",
                        self.consecutive_warnings
                    ))
                } else {
                    Some(msg)
                }
            }
            None => {
                self.consecutive_warnings = 0;
                None
            }
        }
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
    fn canonicalizes_json_args_detects_period3_and_escalates_consecutive_warnings() {
        // Equivalent JSON with different key orders and whitespace must match as identical repeats
        assert_eq!(
            canonicalize_json_args(r#" { "b": 2, "a": { "z": 9, "y": 1 } } "#),
            canonicalize_json_args(r#"{"a":{"y":1,"z":9},"b":2}"#)
        );

        let mut d = AntiPollDetector::new(8).with_escalation_threshold(2);
        assert!(
            d.observe("http_request", r#"{"url":"https://a","method":"GET"}"#)
                .is_none()
        );
        assert!(
            d.observe(
                "http_request",
                r#" { "method" : "GET" , "url" : "https://a" } "#
            )
            .is_none()
        );
        let w1 = d.observe("http_request", r#"{"method":"GET","url":"https://a"}"#);
        assert!(w1.is_some());
        assert!(!d.is_escalated());
        assert_eq!(d.consecutive_warnings(), 1);

        // Next consecutive repeat escalates
        let w2 = d.observe("http_request", r#"{"url":"https://a","method":"GET"}"#);
        assert!(w2.as_deref().is_some_and(|s| s.contains("[ESCALATED x2]")));
        assert!(d.is_escalated());

        // A genuinely new call resets consecutive warning escalation
        assert!(d.observe("list_assets", "{}").is_none());
        assert_eq!(d.consecutive_warnings(), 0);
        assert!(!d.is_escalated());

        // Period-3 oscillation: A-B-C-A-B-C
        let mut d3 = AntiPollDetector::new(8);
        assert!(d3.observe("http_request", r#"{"id":1}"#).is_none());
        assert!(d3.observe("search_traffic", r#"{"q":"x"}"#).is_none());
        assert!(d3.observe("list_assets", "{}").is_none());
        assert!(d3.observe("http_request", r#"{"id": 1}"#).is_none());
        assert!(d3.observe("search_traffic", r#"{"q": "x"}"#).is_none());
        let p3 = d3.observe("list_assets", " { } ");
        assert!(p3.as_deref().is_some_and(|s| s.contains("period-3")));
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

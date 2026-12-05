//! Anti-polling loop detector & stagnation guardrails inspired by ARTEX (`agent/antipoll.go`).
//!
//! Detects repetitive identical tool invocations or A-B-A-B oscillation and emits a concise
//! steering nudge so autonomous runs never burn token budgets polling unchanged state.

use std::collections::VecDeque;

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
}

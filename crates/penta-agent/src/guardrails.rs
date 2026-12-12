//! Anti-polling loop detector & stagnation guardrails ported from ARTEX (`agent/antipoll.go`).
//!
//! A call counts as a repeat only when the same read-only call (tool + canonical arguments)
//! returned the same result: polling something that keeps changing is progress, not a loop.
//! Calls that change state (non-GET/HEAD HTTP methods, shell commands that send data) reset the
//! detector, and bare `sleep` commands are not calls at all. On top of that signature it detects
//! three identical repeats, A-B-A-B and A-B-C-A-B-C oscillation, escalating repeated warnings.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};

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

    /// Record a finished tool call and its result, and return a corrective steering warning
    /// (escalating after repeated consecutive violations) when the agent is polling an unchanged
    /// result or oscillating between calls whose results do not change.
    pub fn observe(&mut self, tool_name: &str, raw_args: &str, output: &str) -> Option<String> {
        let args: Option<Value> = serde_json::from_str(raw_args).ok();
        let command = args
            .as_ref()
            .and_then(|a| a.get("command"))
            .and_then(Value::as_str)
            .map(str::trim);
        if command.is_some_and(is_sleep_only) {
            return None;
        }
        if is_mutating_call(args.as_ref(), command) {
            self.reset();
            return None;
        }
        let canonical = canonicalize_json_args(raw_args);
        let sig = format!(
            "{tool_name}:{canonical}#{:016x}",
            result_fingerprint(output)
        );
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
                "Anti-poll guardrail: '{tool_name}' was called 3 times in a row with identical arguments and got the same result each time. Pivot to a new hypothesis, inspect a different endpoint, or conclude."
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

    fn reset(&mut self) {
        self.recent.clear();
        self.consecutive_warnings = 0;
    }
}

/// Per-call `key=value` tokens that change on every call even when the result does not (the
/// recorded traffic row id, timings). They are left out of the result fingerprint.
const VOLATILE_RESULT_KEYS: &[&str] = &["traffic_id", "duration_ms"];

/// Hash of a tool result with per-call volatile tokens removed, so `http_request` results that
/// differ only in `traffic_id`/`duration_ms` count as the same result (status + body).
fn result_fingerprint(output: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    for token in output.split_whitespace() {
        let volatile = token
            .split_once('=')
            .is_some_and(|(key, _)| VOLATILE_RESULT_KEYS.contains(&key));
        if !volatile {
            token.hash(&mut hasher);
        }
    }
    hasher.finish()
}

/// `sleep 5`, `sleep 5; sleep 2`: waiting is not a call (ARTEX `bashOnlySleepRe`).
fn is_sleep_only(command: &str) -> bool {
    let mut saw_sleep = false;
    for part in command
        .split([';', '&', '|'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let mut words = part.split_whitespace();
        let is_sleep = words
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("sleep"))
            && words
                .next()
                .is_some_and(|n| n.chars().next().is_some_and(|c| c.is_ascii_digit()))
            && words.next().is_none();
        if !is_sleep {
            return false;
        }
        saw_sleep = true;
    }
    saw_sleep
}

/// Calls that change state reset the detector (ARTEX `bashMutateHintRe` and the WebFetch method
/// check): an HTTP method other than GET/HEAD, or a shell command that sends a body or form.
fn is_mutating_call(args: Option<&Value>, command: Option<&str>) -> bool {
    let method = args
        .and_then(|a| a.get("method"))
        .and_then(Value::as_str)
        .map(|m| m.trim().to_ascii_uppercase());
    if method.is_some_and(|m| !m.is_empty() && m != "GET" && m != "HEAD") {
        return true;
    }
    let Some(command) = command else {
        return false;
    };
    let words: Vec<&str> = command.split_whitespace().collect();
    words.iter().enumerate().any(|(i, w)| {
        let w = w.trim_matches(['"', '\'']);
        let request_flag = w == "-X" || w == "--request";
        let inline_method = w
            .strip_prefix("-X")
            .or_else(|| w.strip_prefix("--request="))
            .filter(|m| !m.is_empty());
        let method_word = if request_flag {
            words.get(i + 1).map(|m| m.trim_matches(['"', '\'']))
        } else {
            inline_method
        };
        method_word.is_some_and(|m| {
            ["POST", "PUT", "PATCH", "DELETE"]
                .iter()
                .any(|x| m.eq_ignore_ascii_case(x))
        }) || [
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "-F",
            "--form",
        ]
        .iter()
        .any(|flag| w == *flag || w.starts_with(&format!("{flag}=")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_results_warn_but_changing_results_do_not() {
        let mut d = AntiPollDetector::new(8);
        assert!(d.observe("list_assets", "{}", "3 assets").is_none());
        assert!(d.observe("list_assets", "{}", "3 assets").is_none());
        assert!(d.observe("list_assets", "{}", "3 assets").is_some());

        // Polling a job whose status keeps changing is progress, not a loop.
        let mut d = AntiPollDetector::new(8);
        for status in [
            "queued",
            "running 10%",
            "running 60%",
            "running 90%",
            "done",
        ] {
            assert!(
                d.observe("scan_status", r#"{"id":7}"#, status).is_none(),
                "warned on changing result {status}"
            );
        }

        // A-B-A-B with unchanged results warns; the same calls with changing results do not.
        let mut d = AntiPollDetector::new(8);
        assert!(d.observe("http_request", "a", "x").is_none());
        assert!(d.observe("search_traffic", "b", "y").is_none());
        assert!(d.observe("http_request", "a", "x").is_none());
        assert!(d.observe("search_traffic", "b", "y").is_some());
        let mut d = AntiPollDetector::new(8);
        for i in 0..4 {
            assert!(d.observe("http_request", "a", &format!("x{i}")).is_none());
            assert!(d.observe("search_traffic", "b", "y").is_none());
        }
    }

    #[test]
    fn state_changing_calls_reset_and_bare_sleeps_are_not_calls() {
        let get = r#"{"method":"GET","url":"http://127.0.0.1:3000/api/orders"}"#;
        let mut d = AntiPollDetector::new(8);
        assert!(d.observe("http_request", get, "[]").is_none());
        assert!(d.observe("http_request", get, "[]").is_none());
        // A POST in between resets the run of repeats.
        let post = r#"{"method":"POST","url":"http://127.0.0.1:3000/api/orders"}"#;
        assert!(d.observe("http_request", post, "201").is_none());
        assert!(d.observe("http_request", get, "[]").is_none());
        assert!(d.observe("http_request", get, "[]").is_none());
        // `sleep` between polls is not a call, so it does not break the run.
        assert!(d.observe("shell", r#"{"command":"sleep 5"}"#, "").is_none());
        assert!(d.observe("http_request", get, "[]").is_some());

        let mut d = AntiPollDetector::new(8);
        let curl_post = r#"{"command":"curl -s -X POST http://127.0.0.1:3000/api/x"}"#;
        let curl_data = r#"{"command":"curl -s --data a=1 http://127.0.0.1:3000/api/x"}"#;
        for _ in 0..4 {
            assert!(d.observe("shell", curl_post, "ok").is_none());
            assert!(d.observe("shell", curl_data, "ok").is_none());
        }
        assert!(is_sleep_only("sleep 5; sleep 2"));
        assert!(!is_sleep_only("sleep 5; curl http://a"));
    }

    #[test]
    fn http_request_results_differing_only_in_traffic_id_and_duration_are_repeats() {
        let get = r#"{"method":"GET","url":"http://127.0.0.1:3000/api/orders"}"#;
        let out = |id: u32, ms: u32, body: &str| {
            format!("traffic_id={id} status=200 duration_ms={ms}\n<untrusted>{body}</untrusted>")
        };
        let mut d = AntiPollDetector::new(8);
        assert!(d.observe("http_request", get, &out(11, 40, "[]")).is_none());
        assert!(d.observe("http_request", get, &out(12, 37, "[]")).is_none());
        assert!(d.observe("http_request", get, &out(13, 52, "[]")).is_some());

        // A changing body is progress, whatever the ids do.
        let mut d = AntiPollDetector::new(8);
        for (i, body) in ["[]", "[1]", "[1,2]", "[1,2,3]"].into_iter().enumerate() {
            let id = u32::try_from(i).unwrap_or(0);
            assert!(d.observe("http_request", get, &out(id, 40, body)).is_none());
        }
        // A changing status is progress too.
        let mut d = AntiPollDetector::new(8);
        for status in [200, 404, 500] {
            let text = format!("traffic_id=1 status={status} duration_ms=1\n[]");
            assert!(d.observe("http_request", get, &text).is_none());
        }
    }

    #[test]
    fn canonicalizes_json_args_detects_period3_and_escalates_consecutive_warnings() {
        // Equivalent JSON with different key orders and whitespace must match as identical repeats
        assert_eq!(
            canonicalize_json_args(r#" { "b": 2, "a": { "z": 9, "y": 1 } } "#),
            canonicalize_json_args(r#"{"a":{"y":1,"z":9},"b":2}"#)
        );

        let mut d = AntiPollDetector::new(8).with_escalation_threshold(2);
        let out = "HTTP 200";
        assert!(
            d.observe("http_request", r#"{"url":"https://a","method":"GET"}"#, out)
                .is_none()
        );
        assert!(
            d.observe(
                "http_request",
                r#" { "method" : "GET" , "url" : "https://a" } "#,
                out
            )
            .is_none()
        );
        let w1 = d.observe("http_request", r#"{"method":"GET","url":"https://a"}"#, out);
        assert!(w1.is_some());
        assert!(!d.is_escalated());
        assert_eq!(d.consecutive_warnings(), 1);

        // Next consecutive repeat escalates
        let w2 = d.observe("http_request", r#"{"url":"https://a","method":"GET"}"#, out);
        assert!(w2.as_deref().is_some_and(|s| s.contains("[ESCALATED x2]")));
        assert!(d.is_escalated());

        // A genuinely new call resets consecutive warning escalation
        assert!(d.observe("list_assets", "{}", "[]").is_none());
        assert_eq!(d.consecutive_warnings(), 0);
        assert!(!d.is_escalated());

        // Period-3 oscillation: A-B-C-A-B-C
        let mut d3 = AntiPollDetector::new(8);
        assert!(d3.observe("http_request", r#"{"id":1}"#, "a").is_none());
        assert!(d3.observe("search_traffic", r#"{"q":"x"}"#, "b").is_none());
        assert!(d3.observe("list_assets", "{}", "c").is_none());
        assert!(d3.observe("http_request", r#"{"id": 1}"#, "a").is_none());
        assert!(d3.observe("search_traffic", r#"{"q": "x"}"#, "b").is_none());
        let p3 = d3.observe("list_assets", " { } ", "c");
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

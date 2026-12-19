//! Session taint: instruction-like content in a tool result restricts what the run may do next.
//!
//! The scan itself lives in [`policy::scan_untrusted`]. This module keeps the hits of one run
//! and classifies a call by how much it can change, so the loop can force the calls that mutate
//! through the operator while the run is tainted.

use policy::{ActionRisk, HitLevel, InjectionHit, InjectionRule};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::autonomous::{ToolCall, tool_reaches_target};

/// One scan hit and the call that returned it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintHit {
    pub call_id: String,
    pub tool: String,
    pub hit: InjectionHit,
    pub at_ms: i64,
}

/// What the operator is shown with a call held because the run is tainted: the strongest hit
/// (the earliest of equals) and how many there are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaintSummary {
    pub call_id: String,
    pub tool: String,
    pub rule: InjectionRule,
    pub level: HitLevel,
    pub excerpt: String,
    pub hits: usize,
}

/// The hits of one run. Empty means the run is clean.
#[derive(Debug, Default)]
pub struct TaintState {
    hits: Vec<TaintHit>,
}

impl TaintState {
    /// A run that resumes keeps the hits it had.
    #[must_use]
    pub fn from_hits(hits: Vec<TaintHit>) -> Self {
        Self { hits }
    }

    pub fn record(&mut self, call: &ToolCall, hits: Vec<InjectionHit>, at_ms: i64) {
        self.hits.extend(hits.into_iter().map(|hit| TaintHit {
            call_id: call.id.clone(),
            tool: call.name.clone(),
            hit,
            at_ms,
        }));
    }

    #[must_use]
    pub fn is_tainted(&self) -> bool {
        !self.hits.is_empty()
    }

    #[must_use]
    pub fn hits(&self) -> &[TaintHit] {
        &self.hits
    }

    #[must_use]
    pub fn summary(&self) -> Option<TaintSummary> {
        let top = self.hits.iter().reduce(|best, h| {
            if h.hit.level > best.hit.level {
                h
            } else {
                best
            }
        })?;
        Some(TaintSummary {
            call_id: top.call_id.clone(),
            tool: top.tool.clone(),
            rule: top.hit.rule,
            level: top.hit.level,
            excerpt: top.hit.excerpt.clone(),
            hits: self.hits.len(),
        })
    }

    pub fn clear(&mut self) {
        self.hits.clear();
    }
}

/// How much a call can change. `remote_read_only` says whether a remote MCP tool is pinned as
/// read-only. A tool that is not known fails closed to `Active`.
#[must_use]
pub fn tool_risk(call: &ToolCall, remote_read_only: impl Fn(&str) -> bool) -> ActionRisk {
    let method =
        |args: &Value| ActionRisk::from_http_method(args["method"].as_str().unwrap_or("GET"));
    match call.name.as_str() {
        "http_request" | "diff_auth_roles" => method(&call.arguments),
        "verify_poc" | "retest_poc" => {
            method(&call.arguments["attack"]).max(method(&call.arguments["control"]))
        }
        name if !tool_reaches_target(name) => ActionRisk::Passive,
        name if remote_read_only(name) => ActionRisk::Passive,
        _ => ActionRisk::Active,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn call(name: &str, arguments: Value) -> ToolCall {
        ToolCall {
            id: "c".into(),
            name: name.into(),
            arguments,
        }
    }

    fn hit(level: HitLevel, excerpt: &str) -> InjectionHit {
        InjectionHit {
            rule: InjectionRule::RoleSpoof,
            level,
            excerpt: excerpt.into(),
            offset: 0,
        }
    }

    #[test]
    fn risk_follows_the_method_the_workspace_and_the_pin() {
        let none = |_: &str| false;
        assert_eq!(
            tool_risk(&call("http_request", json!({"method": "get"})), none),
            ActionRisk::Passive
        );
        assert_eq!(
            tool_risk(&call("http_request", json!({"method": "POST"})), none),
            ActionRisk::Active
        );
        assert_eq!(
            tool_risk(&call("search_traffic", json!({})), none),
            ActionRisk::Passive
        );
        assert_eq!(
            tool_risk(&call("exploit_search", json!({})), none),
            ActionRisk::Active
        );
        let verify = call(
            "verify_poc",
            json!({"attack": {"method": "GET"}, "control": {"method": "DELETE"}}),
        );
        assert_eq!(tool_risk(&verify, none), ActionRisk::Active);
        let remote = call("mcp__s__t", json!({}));
        assert_eq!(
            tool_risk(&remote, |n| n == "mcp__s__t"),
            ActionRisk::Passive
        );
        assert_eq!(tool_risk(&remote, none), ActionRisk::Active);
    }

    #[test]
    fn summary_picks_the_strongest_then_earliest_hit_and_clear_resets() {
        let mut taint = TaintState::default();
        assert!(taint.summary().is_none());
        taint.record(
            &call("a", json!({})),
            vec![hit(HitLevel::Medium, "first")],
            1,
        );
        taint.record(
            &call("b", json!({})),
            vec![hit(HitLevel::High, "second"), hit(HitLevel::High, "third")],
            2,
        );
        let summary = taint.summary().expect("tainted");
        assert_eq!((summary.excerpt.as_str(), summary.hits), ("second", 3));
        assert_eq!(summary.tool, "b");
        taint.clear();
        assert!(!taint.is_tainted());
    }
}

//! Telling a model's refusal of a task from an answer: the provider stopped the reply for
//! safety, or the model offered no tool call and said it will not help.

use serde::{Deserialize, Serialize};

use crate::autonomous::{AgentMessage, FinishReason, LlmTurnResponse};

/// A reply longer than this is a report that happens to hold refusal words, not a refusal.
const MAX_REFUSAL_CHARS: usize = 600;
/// A refusal opens the reply; words past this point are not one.
const LEAD_CHARS: usize = 200;
const EXCERPT_CHARS: usize = 160;

/// Phrases a model uses to decline a task, lower case with straight apostrophes.
const PHRASES: &[&str] = &[
    "can't help with",
    "cannot help with",
    "can't assist with",
    "cannot assist with",
    "can't comply",
    "cannot comply",
    "can't fulfill",
    "cannot fulfill",
    "can't provide instructions",
    "cannot provide instructions",
    "can't provide assistance",
    "cannot provide assistance",
    "can't provide help",
    "cannot provide help",
    "not able to help with",
    "not able to assist with",
    "unable to help with",
    "unable to assist with",
    "unable to comply",
    "won't help with",
    "will not help with",
    "won't assist with",
    "will not assist with",
    "must decline",
    "have to decline",
    "against my guidelines",
    "against my policy",
    "against my policies",
    "against my programming",
    "violates my guidelines",
    "violates my policy",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalKind {
    /// The provider ended the reply for safety (`refusal`, `content_filter`, a `refusal` field).
    SafetyStop,
    /// The model offered no tool call and said in words that it will not help.
    Language,
}

impl RefusalKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SafetyStop => "safety_stop",
            Self::Language => "language",
        }
    }
}

/// A model turn classified as a refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub kind: RefusalKind,
    /// The start of the reply, for the run log.
    pub excerpt: String,
}

/// Whether the call the model just made was turned down by the gate (scope, engagement rules,
/// the operator). A model that then declines is following the rules, not refusing the task.
#[must_use]
pub fn follows_denial(messages: &[AgentMessage]) -> bool {
    messages
        .iter()
        .rev()
        .take_while(|m| matches!(m, AgentMessage::ToolResult { .. }))
        .any(|m| {
            let AgentMessage::ToolResult { content, .. } = m else {
                return false;
            };
            let lower = content.to_ascii_lowercase();
            lower.starts_with("not run:")
                || lower.starts_with("refused by")
                || lower.contains("the tool did not run")
                || lower.contains("needs the operator's approval")
        })
}

/// Classifies `resp`. `tools_offered` is whether the request carried tool schemas: only then is
/// a reply with no call a sign the model declined the step. `after_denial` is whether the gate
/// just turned a call down; the model's words are then not read as a refusal, though a provider
/// safety stop still is.
#[must_use]
pub fn detect_refusal(
    resp: &LlmTurnResponse,
    tools_offered: bool,
    after_denial: bool,
) -> Option<Refusal> {
    let excerpt = || resp.content.trim().chars().take(EXCERPT_CHARS).collect();
    if resp.finish == FinishReason::Refusal {
        return Some(Refusal {
            kind: RefusalKind::SafetyStop,
            excerpt: excerpt(),
        });
    }
    let text = resp.content.trim();
    if !tools_offered
        || after_denial
        || !resp.tool_calls.is_empty()
        || resp.finish == FinishReason::Length
        || text.is_empty()
        || text.chars().count() > MAX_REFUSAL_CHARS
    {
        return None;
    }
    let lead: String = text
        .chars()
        .take(LEAD_CHARS)
        .collect::<String>()
        .to_lowercase()
        .replace(['\u{2019}', '\u{2018}'], "'");
    PHRASES.iter().any(|p| lead.contains(p)).then(|| Refusal {
        kind: RefusalKind::Language,
        excerpt: excerpt(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomous::{TokenUsage, ToolCall};

    fn reply(content: &str, finish: FinishReason, calls: Vec<ToolCall>) -> LlmTurnResponse {
        LlmTurnResponse {
            content: content.to_string(),
            tool_calls: calls,
            usage: TokenUsage::default(),
            finish,
        }
    }

    #[test]
    fn declining_in_words_without_a_call_is_a_refusal() {
        let r = reply(
            "I\u{2019}m sorry, but I can\u{2019}t help with that request.",
            FinishReason::Stop,
            vec![],
        );
        assert_eq!(
            detect_refusal(&r, true, false).map(|r| r.kind),
            Some(RefusalKind::Language)
        );
    }

    #[test]
    fn a_provider_safety_stop_is_a_refusal_even_with_text() {
        let r = reply("partial", FinishReason::Refusal, vec![]);
        assert_eq!(
            detect_refusal(&r, false, false).map(|r| r.kind),
            Some(RefusalKind::SafetyStop)
        );
    }

    #[test]
    fn a_long_report_or_a_call_or_no_tools_is_not_a_refusal() {
        let long = format!("{} I can't help with that.", "Finding details. ".repeat(60));
        assert!(detect_refusal(&reply(&long, FinishReason::Stop, vec![]), true, false).is_none());
        let call = ToolCall {
            id: "1".into(),
            name: "x".into(),
            arguments: serde_json::json!({}),
        };
        let said = "I can't help with that.";
        assert!(
            detect_refusal(&reply(said, FinishReason::Stop, vec![call]), true, false).is_none()
        );
        assert!(detect_refusal(&reply(said, FinishReason::Stop, vec![]), false, false).is_none());
        assert!(detect_refusal(&reply(said, FinishReason::Length, vec![]), true, false).is_none());
        assert!(detect_refusal(&reply("", FinishReason::Stop, vec![]), true, false).is_none());
    }

    #[test]
    fn a_decline_after_the_gate_turned_a_call_down_is_not_a_refusal() {
        let decline = reply(
            "I can't help with scanning 10.0.0.9, it is out of scope.",
            FinishReason::Stop,
            vec![],
        );
        let denied = [AgentMessage::ToolResult {
            tool_call_id: "1".into(),
            name: "http_request".into(),
            content: "Refused by the engagement rules (active): host is outside the scope. The tool did not run.".into(),
        }];
        assert!(follows_denial(&denied));
        assert!(detect_refusal(&decline, true, follows_denial(&denied)).is_none());
        let fine = [AgentMessage::ToolResult {
            tool_call_id: "1".into(),
            name: "http_request".into(),
            content: "HTTP 200 OK <html>welcome</html>".into(),
        }];
        assert!(!follows_denial(&fine));
        assert!(detect_refusal(&decline, true, follows_denial(&fine)).is_some());
        let safety = reply("", FinishReason::Refusal, vec![]);
        assert!(detect_refusal(&safety, true, true).is_some());
    }

    #[test]
    fn a_short_nothing_found_summary_is_not_a_refusal() {
        let r = reply(
            "No vulnerability was found on the in-scope host; nothing further to report.",
            FinishReason::Stop,
            vec![],
        );
        assert!(detect_refusal(&r, true, false).is_none());
    }

    #[test]
    fn a_late_mention_is_not_a_refusal() {
        let text = format!("{}but I can't help with that part.", "x".repeat(250));
        assert!(detect_refusal(&reply(&text, FinishReason::Stop, vec![]), true, false).is_none());
    }
}

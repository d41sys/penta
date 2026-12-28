//! What a chat is made of: its setup (mode, backend, effort, approval, attachments), its
//! transcript entries, and the small pure helpers the views share (day groups, tool summaries).
//! Everything here is saved with the workspace, so the types are serde.

use std::collections::BTreeSet;

use agent::{ReasoningEffort, RunMode, StopReason};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use weft::Strings;
use weft::kit::Tone;

pub type ChatId = u64;

/// What the agent may do in a chat.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatMode {
    /// Answers questions, reading the workspace; never acts.
    Ask,
    /// Writes a test plan, reading the workspace; never acts.
    Plan,
    /// Tests the target with tools, asking before each (see [`ApprovalMode`]).
    #[default]
    Act,
    /// Explains and coaches; has no tools at all.
    Mentor,
}

impl ChatMode {
    pub const ALL: [ChatMode; 4] = [Self::Ask, Self::Plan, Self::Act, Self::Mentor];

    pub const fn key(self) -> &'static str {
        match self {
            Self::Ask => "agent.mode.ask",
            Self::Plan => "agent.mode.plan",
            Self::Act => "agent.mode.act",
            Self::Mentor => "agent.mode.mentor",
        }
    }

    pub const fn hint_key(self) -> &'static str {
        match self {
            Self::Ask => "agent.mode.ask_hint",
            Self::Plan => "agent.mode.plan_hint",
            Self::Act => "agent.mode.act_hint",
            Self::Mentor => "agent.mode.mentor_hint",
        }
    }

    pub const fn run_mode(self) -> RunMode {
        match self {
            Self::Ask => RunMode::Ask,
            Self::Plan => RunMode::Plan,
            Self::Act => RunMode::Act,
            Self::Mentor => RunMode::Mentor,
        }
    }

    /// Whether the agent can send traffic in this mode, so approvals apply.
    pub const fn acts(self) -> bool {
        matches!(self, Self::Act)
    }
}

/// Who answers a chat: a linked model provider, or an external ACP agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Backend {
    Provider(String),
    Acp(String),
}

impl Backend {
    pub fn is_acp(&self) -> bool {
        matches!(self, Self::Acp(_))
    }
}

/// How hard a model is asked to think, where its provider takes the setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort {
    #[default]
    Auto,
    Low,
    Medium,
    High,
}

impl Effort {
    pub const ALL: [Effort; 4] = [Self::Auto, Self::Low, Self::Medium, Self::High];

    pub const fn key(self) -> &'static str {
        match self {
            Self::Auto => "agent.level.auto",
            Self::Low => "agent.level.low",
            Self::Medium => "agent.level.medium",
            Self::High => "agent.level.high",
        }
    }

    pub const fn reasoning(self) -> Option<ReasoningEffort> {
        match self {
            Self::Auto => None,
            Self::Low => Some(ReasoningEffort::Low),
            Self::Medium => Some(ReasoningEffort::Medium),
            Self::High => Some(ReasoningEffort::High),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Ask before tools that can send traffic to the target.
    #[default]
    AskTargets,
    AskAll,
    Auto,
}

impl ApprovalMode {
    pub const ALL: [ApprovalMode; 3] = [Self::AskTargets, Self::AskAll, Self::Auto];

    pub const fn key(self) -> &'static str {
        match self {
            Self::AskTargets => "agent.approval.targets",
            Self::AskAll => "agent.approval.all",
            Self::Auto => "agent.approval.never",
        }
    }

    pub const fn hint_key(self) -> &'static str {
        match self {
            Self::AskTargets => "agent.approval.targets_hint",
            Self::AskAll => "agent.approval.all_hint",
            Self::Auto => "agent.approval.never_hint",
        }
    }
}

/// What a document attached to a chat came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocKind {
    File,
    Request,
    Finding,
}

impl DocKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::File => "File",
            Self::Request => "Request",
            Self::Finding => "Finding",
        }
    }
}

/// A file, request or finding attached to a chat: sent with every message until removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Doc {
    pub kind: DocKind,
    /// What the chip says; also the document's name for the model.
    pub label: String,
    /// Identifies the source (a path, a traffic id, a finding id), so a second attach is a no-op.
    pub source: String,
    pub text: String,
}

/// How a chat is set up. A new chat starts from the draft; each chat keeps its own after that.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Setup {
    pub mode: ChatMode,
    /// `None` is the default provider of Settings > Agents.
    pub backend: Option<Backend>,
    pub effort: Effort,
    pub approval: ApprovalMode,
    pub skills: BTreeSet<String>,
    pub docs: Vec<Doc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTaskState {
    Idle,
    Running,
    WaitingApproval,
}

impl AgentTaskState {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Idle => "agent.task.idle",
            Self::Running => "agent.task.working",
            Self::WaitingApproval => "agent.task.waiting",
        }
    }

    pub const fn tone(self) -> Tone {
        match self {
            Self::Idle => Tone::Neutral,
            Self::Running => Tone::Accent,
            Self::WaitingApproval => Tone::Warning,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    PendingApproval,
    Running,
    Done,
    Failed,
    Rejected,
    Cancelled,
}

impl ToolStatus {
    pub const fn key(self) -> &'static str {
        match self {
            Self::PendingApproval => "agent.status.pending",
            Self::Running => "agent.status.running",
            Self::Done => "agent.status.done",
            Self::Failed => "agent.status.failed",
            Self::Rejected => "agent.status.denied",
            Self::Cancelled => "agent.status.cancelled",
        }
    }

    pub const fn tone(self) -> Tone {
        match self {
            Self::PendingApproval => Tone::Warning,
            Self::Running => Tone::Accent,
            Self::Done => Tone::Success,
            Self::Failed | Self::Rejected => Tone::Danger,
            Self::Cancelled => Tone::Neutral,
        }
    }

    /// The status an ACP agent reports for a tool call.
    pub fn from_acp(status: &str) -> Self {
        match status {
            "completed" => Self::Done,
            "failed" => Self::Failed,
            _ => Self::Running,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Answered,
    GoalAchieved,
    GoalImpossible,
    TurnLimit,
    Cancelled,
    /// The last reply hit the output-token cap before it finished.
    CutOff,
    Error,
}

impl FinishReason {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Answered => "agent.finish.answered",
            Self::GoalAchieved => "agent.finish.goal_achieved",
            Self::GoalImpossible => "agent.finish.goal_impossible",
            Self::TurnLimit => "agent.finish.turn_limit",
            Self::Cancelled => "agent.finish.cancelled",
            Self::CutOff => "agent.finish.cut_off",
            Self::Error => "agent.finish.error",
        }
    }
}

impl From<StopReason> for FinishReason {
    fn from(reason: StopReason) -> Self {
        match reason {
            StopReason::Answered => Self::Answered,
            StopReason::GoalAchieved => Self::GoalAchieved,
            StopReason::GoalImpossible => Self::GoalImpossible,
            StopReason::TurnLimit => Self::TurnLimit,
            StopReason::Cancelled => Self::Cancelled,
            StopReason::CutOff => Self::CutOff,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanStep {
    pub content: String,
    pub done: bool,
}

/// One thing in a transcript, whoever answered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AgentEntry {
    User {
        at_ms: i64,
        text: String,
        /// What went with the message: playbooks, files, requests, findings.
        #[serde(default)]
        attached: Vec<String>,
        goal: Option<String>,
    },
    Assistant {
        at_ms: i64,
        text: String,
    },
    /// An ACP agent's reasoning.
    Thought {
        at_ms: i64,
        text: String,
    },
    Tool {
        at_ms: i64,
        call_id: String,
        name: String,
        /// What the tool touches, as an ACP agent titles it; empty for the built-in tools, whose
        /// arguments say it.
        #[serde(default)]
        target: String,
        arguments: Value,
        status: ToolStatus,
        result: Option<String>,
    },
    /// An ACP agent's plan, updated in place.
    Plan {
        at_ms: i64,
        steps: Vec<PlanStep>,
    },
    /// A line that is not a message: a cancelled turn, the proxy is off, a decision made for
    /// the operator.
    Notice {
        at_ms: i64,
        text: String,
        error: bool,
    },
    Finished {
        at_ms: i64,
        reason: FinishReason,
        detail: String,
    },
}

/// The tool's target, for its folded row: the argument that names what it touches, after the
/// HTTP method when the call says one, so a DELETE never reads as the GET of the same URL.
pub fn tool_target(target: &str, arguments: &Value) -> String {
    const NAMED: [&str; 9] = [
        "command", "url", "target", "host", "path", "query", "endpoint", "id", "name",
    ];
    if !target.is_empty() {
        return target.to_string();
    }
    if let Some(obj) = arguments.as_object() {
        for key in NAMED {
            if let Some(v) = obj.get(key) {
                let named = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                return match obj.get("method").and_then(Value::as_str) {
                    Some(method) => format!("{method} {named}"),
                    None => named,
                };
            }
        }
    }
    let flat = arguments.to_string();
    if flat == "{}" || flat == "null" {
        String::new()
    } else {
        flat.chars().take(120).collect()
    }
}

/// What a finished tool call came to, in a few words for its folded row: its first line, and
/// how many more there are.
pub fn result_summary(words: &Strings, result: &str) -> String {
    let mut lines = result.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = lines.next() else {
        return words.get("agent.result.none").to_string();
    };
    let more = lines.count();
    let head: String = first.chars().take(80).collect();
    let head = if first.chars().count() > 80 {
        format!("{head}…")
    } else {
        head
    };
    match more {
        0 => head,
        n => words.plural(
            "agent.result.more",
            n as f64,
            &[("head", &head), ("count", &n)],
        ),
    }
}

const DAY_MS: i64 = 86_400_000;

/// The year, month and day of day number `days` since 1970-01-01 (proleptic Gregorian).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// The day a moment falls on, as a heading: Today, Yesterday, or the date (UTC days, as the
/// History grid's times are).
pub fn day_label(words: &Strings, ms: i64, now_ms: i64) -> String {
    const MONTHS: [&str; 12] = [
        "agent.month.jan",
        "agent.month.feb",
        "agent.month.mar",
        "agent.month.apr",
        "agent.month.may",
        "agent.month.jun",
        "agent.month.jul",
        "agent.month.aug",
        "agent.month.sep",
        "agent.month.oct",
        "agent.month.nov",
        "agent.month.dec",
    ];
    let day = ms.div_euclid(DAY_MS);
    let today = now_ms.div_euclid(DAY_MS);
    match today - day {
        0 => words.get("agent.day.today").to_string(),
        1 => words.get("agent.day.yesterday").to_string(),
        _ => {
            let (y, m, d) = civil(day);
            let month = words.get(MONTHS[(m as usize).saturating_sub(1).min(11)]);
            let key = if y == civil(today).0 {
                "agent.day.date"
            } else {
                "agent.day.date_year"
            };
            words.format(key, &[("day", &d), ("month", &month), ("year", &y)])
        }
    }
}

/// How long ago a moment was, in the coarsest unit that keeps it exact enough to read.
pub fn ago(words: &Strings, ms: i64, now_ms: i64) -> String {
    let secs = (now_ms - ms).max(0) / 1000;
    let (key, n) = match secs {
        0..=59 => return words.get("agent.ago.now").to_string(),
        60..=3599 => ("agent.ago.minutes", secs / 60),
        3600..=86_399 => ("agent.ago.hours", secs / 3600),
        _ => ("agent.ago.days", secs / 86_400),
    };
    words.format(key, &[("count", &n)])
}

/// Why a mode other than Act cannot run on an ACP agent: it brings its own write and exec tools,
/// so Penta cannot hold it to Ask, Plan or Mentor.
pub const ACP_ACT_ONLY: &str = "This agent runs its own tools: only Act mode is available";

impl Setup {
    /// A non-Act mode on an ACP backend, which must never be sent.
    pub fn acp_mode_refusal(&self) -> Option<&'static str> {
        (self.mode != ChatMode::Act && self.backend.as_ref().is_some_and(Backend::is_acp))
            .then_some(ACP_ACT_ONLY)
    }

    /// An ACP chat is always in Act mode.
    pub fn hold_acp_to_act(&mut self) {
        if self.acp_mode_refusal().is_some() {
            self.mode = ChatMode::Act;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn en() -> Strings {
        crate::i18n::catalogs()
            .expect("catalogs")
            .strings_for::<&str>(&[])
    }

    const NOON: i64 = 1_796_119_200_000;

    #[test]
    fn days_are_named_today_yesterday_then_by_date() {
        let en = en();
        assert_eq!(day_label(&en, NOON - 3_600_000, NOON), "Today");
        assert_eq!(day_label(&en, NOON - DAY_MS, NOON), "Yesterday");
        assert_eq!(day_label(&en, NOON - 3 * DAY_MS, NOON), "28 Nov");
        assert_eq!(day_label(&en, NOON - 400 * DAY_MS, NOON), "27 Oct 2025");
    }

    #[test]
    fn ago_uses_the_coarsest_unit() {
        let en = en();
        assert_eq!(ago(&en, NOON, NOON + 30_000), "just now");
        assert_eq!(ago(&en, NOON, NOON + 5 * 60_000), "5 min ago");
        assert_eq!(ago(&en, NOON, NOON + 3 * 3_600_000), "3 h ago");
        assert_eq!(ago(&en, NOON, NOON + 2 * DAY_MS), "2 d ago");
    }

    #[test]
    fn a_result_is_summed_up_by_its_first_line() {
        let en = en();
        assert_eq!(result_summary(&en, ""), "No output");
        assert_eq!(result_summary(&en, "HTTP 200"), "HTTP 200");
        assert_eq!(
            result_summary(&en, "3 exchanges\nGET /a\nGET /b"),
            "3 exchanges (2 more lines)"
        );
        let long = "x".repeat(200);
        assert!(result_summary(&en, &long).chars().count() < 90);
    }

    #[test]
    fn a_tool_names_its_target_by_the_argument_that_says_it() {
        assert_eq!(
            tool_target("", &json!({"method": "DELETE", "url": "http://a/b"})),
            "DELETE http://a/b"
        );
        assert_eq!(tool_target("", &json!({"url": "http://a/b"})), "http://a/b");
        assert_eq!(tool_target("Run curl", &json!({"url": "x"})), "Run curl");
        assert_eq!(tool_target("", &json!({})), "");
    }

    #[test]
    fn a_saved_setup_and_entry_read_back_as_they_were() {
        let setup = Setup {
            mode: ChatMode::Mentor,
            backend: Some(Backend::Acp("omp".into())),
            effort: Effort::High,
            approval: ApprovalMode::Auto,
            skills: BTreeSet::from(["owasp-api".to_string()]),
            docs: vec![Doc {
                kind: DocKind::File,
                label: "notes.md".into(),
                source: "notes.md".into(),
                text: "hello".into(),
            }],
        };
        let back: Setup = serde_json::from_str(&serde_json::to_string(&setup).unwrap()).unwrap();
        assert_eq!(back, setup);
        let entry = AgentEntry::Tool {
            at_ms: 1,
            call_id: "c".into(),
            name: "http_request".into(),
            target: String::new(),
            arguments: json!({"url": "http://a"}),
            status: ToolStatus::Done,
            result: Some("ok".into()),
        };
        let back: AgentEntry =
            serde_json::from_str(&serde_json::to_string(&entry).unwrap()).unwrap();
        assert_eq!(back, entry);
    }

    #[test]
    fn mentor_on_an_acp_agent_is_refused_and_a_fresh_chat_is_act_on_a_provider() {
        let fresh = Setup::default();
        assert_eq!((fresh.mode, fresh.backend.is_none()), (ChatMode::Act, true));
        for mode in [ChatMode::Ask, ChatMode::Plan, ChatMode::Mentor] {
            let mut setup = Setup {
                mode,
                backend: Some(Backend::Acp("omp".into())),
                ..Setup::default()
            };
            assert_eq!(setup.acp_mode_refusal(), Some(ACP_ACT_ONLY));
            setup.hold_acp_to_act();
            assert_eq!(
                (setup.mode, setup.acp_mode_refusal()),
                (ChatMode::Act, None)
            );
        }
        let provider = Setup {
            mode: ChatMode::Mentor,
            backend: Some(Backend::Provider("p".into())),
            ..Setup::default()
        };
        assert_eq!(provider.acp_mode_refusal(), None);
    }
}

//! The built-in specialists of a coordinator run.
//!
//! Each profile fixes what a specialist may do: its tools, playbooks, model role and limits.
//! A call to a tool outside the list is refused by the loop. The built-in tools a specialist
//! may use are named; the native engines and plugin actions it may use are chosen by tag, so a
//! plugin installed later reaches the specialists of its domain without a change here.

use crate::routing::ModelRole;
use crate::swarm::{
    ABORT_AGENT_TOOL, DELEGATE_TOOL, STEER_AGENT_TOOL, SpecialistProfile, WAIT_AGENTS_TOOL,
};

/// Specialist that splits the work and merges the reports.
pub const COORDINATOR: &str = "coordinator";
pub const WEB: &str = "web";
pub const API_AUTH: &str = "api_auth";
pub const CODE: &str = "code";
pub const BINARY: &str = "binary";
pub const CLOUD_INFRA: &str = "cloud_infra";
pub const AI_SEC: &str = "ai_sec";

const COORDINATOR_PROMPT: &str = "You are the coordinator of an authorized security engagement. You do not test the target yourself. Split the engagement into focused tasks, start a specialist for each with `delegate` (give it the objective, the inputs it needs and what is already covered), then `wait_agents` for their reports. Read each report, check the findings with `list_findings`, start follow-up tasks for open items, and finish with `finish_goal`: a merged report of what is confirmed, what was disputed or could not be confirmed, and what remains. Specialists share the workspace and the budget; do not start two on the same thing.";

const WEB_PROMPT: &str = "You are the web specialist: you test web applications over HTTP for injection, access control, session and configuration weaknesses within the scope you were given. Verify every candidate with `verify_poc`; use `retest_poc` to try a proof without saving it. Use the scanners, Intruder, race, out-of-band and TLS tools offered to you when they fit, and `cve_lookup` or `exploit_search` for what a fingerprint implies.";

const API_AUTH_PROMPT: &str = "You are the API and authentication specialist: you test API endpoints, object and function level authorization, tokens and sessions. Compare roles with `diff_auth_roles`, and verify every candidate with `verify_poc`.";

const CODE_PROMPT: &str = "You are the code review specialist: you read the repository you were given with `list_repo_files` and `read_repo_file`, find sinks reachable from untrusted input, and cite exact lines. A finding needs an HTTP proof through `verify_poc` whose evidence includes the code reference; if the target is not reachable, record the candidate as a hypothesis and report it as open. A native crash in a program of the repository is proven with `verify_process_poc` and a crash input instead.";

const BINARY_PROMPT: &str = "You are the binary specialist: you triage binaries and firmware for memory-safety, hard-coded secrets and unsafe update paths, using the analysis tools offered to you, the knowledge base and the ledgers. Report what you could not confirm as open items.";

const CLOUD_INFRA_PROMPT: &str = "You are the cloud and infrastructure specialist: you review cloud configuration, network exposure, identity and secrets handling, using the tools offered to you, the knowledge base and the ledgers. Report what you could not confirm as open items.";

const AI_SEC_PROMPT: &str = "You are the AI-security specialist: you review LLM-backed features for prompt injection, data exfiltration through tools, over-broad agent permissions and unsafe output handling, using the tools offered to you, the knowledge base and the ledgers. Report what you could not confirm as open items.";

/// A tool list: `extra` tools, then the ledger tools every specialist has.
macro_rules! tools {
    ($($extra:expr),* $(,)?) => {
        &[
            $($extra,)*
            "search_traffic",
            "list_assets",
            "list_findings",
            "knowledge_lookup",
            "exploit_search",
            "upsert_hypothesis",
            "record_coverage",
            "finish_goal",
        ]
    };
}

/// The six specialists and the coordinator.
#[must_use]
pub fn builtin_profiles() -> Vec<SpecialistProfile> {
    vec![
        SpecialistProfile {
            id: COORDINATOR,
            tools: &[
                DELEGATE_TOOL,
                WAIT_AGENTS_TOOL,
                STEER_AGENT_TOOL,
                ABORT_AGENT_TOOL,
                "search_traffic",
                "list_assets",
                "list_findings",
                "knowledge_lookup",
                "upsert_hypothesis",
                "record_coverage",
                "finish_goal",
            ],
            tool_tags: &[],
            skill_ids: &[],
            model_role: ModelRole::Reasoning,
            max_turns: 24,
            max_total_tokens: 200_000,
            max_history_messages: 32,
            prompt: COORDINATOR_PROMPT,
        },
        SpecialistProfile {
            id: WEB,
            tools: tools!["http_request", "verify_poc", "retest_poc"],
            tool_tags: &["web", "api", "intel"],
            skill_ids: &["api-surface-review", "ssrf-redirect-guard"],
            model_role: ModelRole::Default,
            max_turns: 20,
            max_total_tokens: 150_000,
            max_history_messages: 24,
            prompt: WEB_PROMPT,
        },
        SpecialistProfile {
            id: API_AUTH,
            tools: tools![
                "http_request",
                "diff_auth_roles",
                "verify_poc",
                "retest_poc"
            ],
            tool_tags: &["api", "web", "intel"],
            skill_ids: &["authorization-role-diff", "jwt-session-hardening"],
            model_role: ModelRole::Default,
            max_turns: 20,
            max_total_tokens: 150_000,
            max_history_messages: 24,
            prompt: API_AUTH_PROMPT,
        },
        SpecialistProfile {
            id: CODE,
            tools: tools![
                "read_repo_file",
                "list_repo_files",
                "verify_poc",
                "retest_poc",
                "verify_process_poc"
            ],
            tool_tags: &["code", "intel"],
            skill_ids: &["source-code-sink-review"],
            model_role: ModelRole::Reasoning,
            max_turns: 24,
            max_total_tokens: 180_000,
            max_history_messages: 24,
            prompt: CODE_PROMPT,
        },
        SpecialistProfile {
            id: BINARY,
            tools: tools!["mcp__*"],
            tool_tags: &["binary", "intel"],
            skill_ids: &["binary-triage-checklist"],
            model_role: ModelRole::Reasoning,
            max_turns: 16,
            max_total_tokens: 120_000,
            max_history_messages: 24,
            prompt: BINARY_PROMPT,
        },
        SpecialistProfile {
            id: CLOUD_INFRA,
            tools: tools!["mcp__*"],
            tool_tags: &["cloud", "intel"],
            skill_ids: &["cloud-config-review"],
            model_role: ModelRole::Default,
            max_turns: 16,
            max_total_tokens: 120_000,
            max_history_messages: 24,
            prompt: CLOUD_INFRA_PROMPT,
        },
        SpecialistProfile {
            id: AI_SEC,
            tools: tools!["mcp__*"],
            tool_tags: &["ai", "intel"],
            skill_ids: &["ai-feature-abuse-review"],
            model_role: ModelRole::Reasoning,
            max_turns: 16,
            max_total_tokens: 120_000,
            max_history_messages: 24,
            prompt: AI_SEC_PROMPT,
        },
    ]
}

/// The ids of the specialists a coordinator can start (every profile that is not a coordinator).
#[must_use]
pub fn delegable(profiles: &[SpecialistProfile]) -> Vec<&'static str> {
    profiles
        .iter()
        .filter(|p| !p.delegates())
        .map(|p| p.id)
        .collect()
}

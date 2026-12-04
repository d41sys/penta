//! Agent Client Protocol (ACP) client allowing operators to run existing Claude Code,
//! Codex, or GitHub Copilot sessions inside Penta under `penta-policy` and redacted logs.

use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy, evaluate_shell_command};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Supported external Agent Client Protocol (ACP) adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpProvider {
    ClaudeCode,
    Codex,
    GitHubCopilot,
}

impl AcpProvider {
    #[must_use]
    pub const fn adapter_package(self) -> &'static str {
        match self {
            Self::ClaudeCode => "@agentclientprotocol/claude-agent-acp",
            Self::Codex => "@agentclientprotocol/codex-acp",
            Self::GitHubCopilot => "github-copilot-cli",
        }
    }
}

/// Outbound ACP JSON-RPC 2.0 request frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpFrame {
    pub jsonrpc: String,
    pub id: u64,
    pub method: String,
    pub params: Value,
}

/// Build a standard ACP `session/prompt` frame with workspace scope context.
#[must_use]
pub fn build_prompt_frame(id: u64, session_id: &str, prompt: &str) -> AcpFrame {
    AcpFrame {
        jsonrpc: "2.0".to_string(),
        id,
        method: "session/prompt".to_string(),
        params: json!({
            "sessionId": session_id,
            "prompt": [{ "type": "text", "text": prompt }]
        }),
    }
}

/// Build an ACP `session/steering` frame to redirect an in-flight agent without killing the run.
#[must_use]
pub fn build_steering_frame(id: u64, session_id: &str, instruction: &str) -> AcpFrame {
    AcpFrame {
        jsonrpc: "2.0".to_string(),
        id,
        method: "session/steering".to_string(),
        params: json!({
            "sessionId": session_id,
            "instruction": instruction
        }),
    }
}

/// Gate an incoming ACP tool/command permission request through `penta-policy`.
#[must_use]
pub fn evaluate_acp_permission(
    policy: &ScopePolicy,
    command: Option<&str>,
    target_url: Option<&str>,
    risk: ActionRisk,
) -> PolicyDecision {
    if let Some(cmd) = command {
        let shell_decision = evaluate_shell_command(cmd);
        if !matches!(shell_decision, PolicyDecision::Allow) {
            return shell_decision;
        }
    }
    if let Some(url) = target_url {
        return policy.evaluate_url(url, risk);
    }
    match risk {
        ActionRisk::Intrusive => PolicyDecision::RequireApproval {
            reason: "ACP requested an intrusive tool call".to_string(),
        },
        ActionRisk::Passive | ActionRisk::Active => PolicyDecision::Allow,
    }
}

const REDACTED_KEYS: &[&str] = &[
    "apikey",
    "api_key",
    "x-api-key",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "proxy-authorization",
    "bearer",
    "cookie",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "private_key",
];

/// Recursively redact credential fields before persisting ACP traffic logs.
#[must_use]
pub fn redact_acp_payload(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if REDACTED_KEYS.iter().any(|rk| lower.contains(rk)) {
                    out.insert(k.clone(), Value::String("<redacted>".to_string()));
                } else {
                    out.insert(k.clone(), redact_acp_payload(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_acp_payload).collect()),
        other => other.clone(),
    }
}

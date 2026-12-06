//! Agent Client Protocol (ACP) client allowing operators to run existing Claude Code,
//! Codex, or GitHub Copilot sessions inside Penta under `penta-policy` and redacted logs.

use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy, evaluate_shell_command_with_policy};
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
        let shell_decision = evaluate_shell_command_with_policy(cmd, policy);
        if !matches!(shell_decision, PolicyDecision::Allow) {
            return shell_decision;
        }
    }
    let subject = command.or(target_url).unwrap_or("acp_tool_call");
    let risk_decision = policy.evaluate_action_risk(risk, subject);
    if matches!(risk_decision, PolicyDecision::Deny { .. }) {
        return risk_decision;
    }
    if let Some(url) = target_url {
        return policy.evaluate_url(url, risk);
    }
    risk_decision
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

/// Live stdio JSON-RPC 2.0 Agent Client Protocol (ACP) subprocess session.
pub struct AcpSession {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    stdout: tokio::io::BufReader<tokio::process::ChildStdout>,
    next_id: u64,
}

impl std::fmt::Debug for AcpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpSession")
            .field("next_id", &self.next_id)
            .finish_non_exhaustive()
    }
}

impl AcpSession {
    /// Spawn an ACP adapter subprocess with stdio JSON-RPC pipes and `kill_on_drop(true)`.
    pub fn spawn(
        program: &str,
        args: &[String],
        working_dir: &std::path::Path,
        proxy_url: Option<&str>,
    ) -> Result<Self, std::io::Error> {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args)
            .current_dir(working_dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        if let Some(proxy) = proxy_url {
            cmd.env("HTTP_PROXY", proxy).env("HTTPS_PROXY", proxy);
        }
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "missing ACP stdin")
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "missing ACP stdout")
        })?;
        Ok(Self {
            child,
            stdin,
            stdout: tokio::io::BufReader::new(stdout),
            next_id: 1,
        })
    }

    /// Send an ACP `session/prompt` frame over newline-delimited JSON-RPC 2.0.
    pub async fn send_prompt(
        &mut self,
        session_id: &str,
        prompt: &str,
    ) -> Result<u64, std::io::Error> {
        use tokio::io::AsyncWriteExt;
        let id = self.next_id;
        self.next_id += 1;
        let frame = build_prompt_frame(id, session_id, prompt);
        let line = serde_json::to_string(&frame)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        Ok(id)
    }

    /// Send an ACP `session/steering` frame to redirect an active external agent session.
    pub async fn send_steering(
        &mut self,
        session_id: &str,
        instruction: &str,
    ) -> Result<u64, std::io::Error> {
        use tokio::io::AsyncWriteExt;
        let id = self.next_id;
        self.next_id += 1;
        let frame = build_steering_frame(id, session_id, instruction);
        let line = serde_json::to_string(&frame)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        Ok(id)
    }

    /// Read the next JSON-RPC line from the ACP adapter, returning its redacted payload.
    pub async fn read_next_redacted(&mut self) -> Result<Option<Value>, std::io::Error> {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).await?;
        if n == 0 {
            return Ok(None);
        }
        let parsed: Value = serde_json::from_str(line.trim())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Some(redact_acp_payload(&parsed)))
    }

    /// Terminate the underlying ACP adapter process cleanly.
    pub async fn terminate(&mut self) -> Result<(), std::io::Error> {
        let _ = self.child.kill().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acp_permission_gate_enforces_passive_only_lock_even_without_target_url() {
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);

        // Active & Intrusive without target_url are DENIED under passive_only_lock
        assert!(matches!(
            evaluate_acp_permission(&locked, Some("echo probe"), None, ActionRisk::Active),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_acp_permission(&locked, None, None, ActionRisk::Intrusive),
            PolicyDecision::Deny { .. }
        ));

        // Offensive tool and mutating curl command are DENIED (not RequireApproval) under passive_only_lock
        assert!(matches!(
            evaluate_acp_permission(
                &locked,
                Some("sqlmap -u http://127.0.0.1/api?id=1"),
                None,
                ActionRisk::Passive
            ),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_acp_permission(
                &locked,
                Some("curl -X POST http://127.0.0.1/api"),
                None,
                ActionRisk::Passive
            ),
            PolicyDecision::Deny { .. }
        ));

        // Passive command without mutating flags remains allowed
        assert_eq!(
            evaluate_acp_permission(
                &locked,
                Some("curl -sI http://127.0.0.1"),
                Some("http://127.0.0.1/health"),
                ActionRisk::Passive
            ),
            PolicyDecision::Allow
        );
    }
}

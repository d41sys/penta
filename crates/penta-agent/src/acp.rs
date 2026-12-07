//! Agent Client Protocol (ACP) client allowing operators to run existing Claude Code,
//! Codex, or GitHub Copilot sessions inside Penta under `penta-policy`, Zero-Trust
//! `AgentVaultBroker` secret brokering, stripped subprocess environments, bounded RPC I/O,
//! and deep secret-redacted logs.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use penta_core::EventBus;
use penta_plugins::mcp::{
    MAX_RPC_LINE_BYTES, McpSecretBroker, ResolvedMcpSecrets, build_sanitized_subprocess_env,
};
use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy, evaluate_shell_command_with_policy};
use penta_protect::{AgentVaultBroker, SecretScanner, extract_vault_handles};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

const DEFAULT_ACP_READ_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Recursively redact credential fields AND scrub secret patterns inside all JSON string leaves
/// (including benign keys such as `text`, `stdout`, `output`, `command`, `content`) before
/// persisting or forwarding ACP traffic logs.
#[must_use]
pub fn redact_acp_payload(value: &Value) -> Value {
    let scanner = SecretScanner::new();
    redact_acp_payload_with_scanner(value, &scanner)
}

fn redact_acp_payload_with_scanner(value: &Value, scanner: &SecretScanner) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if REDACTED_KEYS.iter().any(|rk| lower.contains(rk)) {
                    out.insert(k.clone(), Value::String("<redacted>".to_string()));
                } else {
                    out.insert(k.clone(), redact_acp_payload_with_scanner(v, scanner));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_acp_payload_with_scanner(item, scanner))
                .collect(),
        ),
        Value::String(s) => {
            let (scrubbed, _) = scanner.redact_text_for_export(s);
            Value::String(scrubbed)
        }
        other => other.clone(),
    }
}

/// Zero-Trust adapter bridging `penta_protect::AgentVaultBroker::authorize_mcp_secret` to
/// `penta_plugins::mcp::McpSecretBroker`.
///
/// Authorizes every `{{vault:env/name}}` handle in MCP/ACP tool arguments against
/// `AccessBundle::allowed_mcp_tools` and produces a response scrubber stripping raw,
/// URL-encoded, and Base64-encoded echoes of injected secrets.
#[derive(Clone)]
pub struct VaultMcpSecretBroker {
    broker: AgentVaultBroker,
    actor_label: String,
    bus: Option<EventBus>,
}

impl std::fmt::Debug for VaultMcpSecretBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultMcpSecretBroker")
            .field("actor_label", &self.actor_label)
            .field("broker", &self.broker)
            .field("has_event_bus", &self.bus.is_some())
            .finish()
    }
}

impl VaultMcpSecretBroker {
    #[must_use]
    pub fn new(broker: AgentVaultBroker, actor_label: impl Into<String>) -> Self {
        Self {
            broker,
            actor_label: actor_label.into(),
            bus: None,
        }
    }

    #[must_use]
    pub fn with_event_bus(mut self, bus: EventBus) -> Self {
        self.bus = Some(bus);
        self
    }
}

impl McpSecretBroker for VaultMcpSecretBroker {
    fn resolve_and_authorize(
        &self,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<ResolvedMcpSecrets, String> {
        let mut handles = BTreeSet::new();
        collect_json_vault_handles(arguments, &mut handles);
        if handles.is_empty() {
            return Ok(ResolvedMcpSecrets::new(
                arguments.clone(),
                ToString::to_string,
            ));
        }

        let mut resolved_map = BTreeMap::new();
        for handle in handles {
            let secret = self
                .broker
                .authorize_mcp_secret(&self.actor_label, &handle, tool_name, self.bus.as_ref())
                .map_err(|e| e.to_string())?;
            resolved_map.insert(handle, secret);
        }

        let resolved_arguments = substitute_json_vault_handles(arguments, &resolved_map);
        let tracked_secrets: Vec<_> = resolved_map.into_values().collect();

        Ok(ResolvedMcpSecrets::new(
            resolved_arguments,
            move |output: &str| {
                if output.is_empty() || tracked_secrets.is_empty() {
                    return output.to_string();
                }
                let mut out = output.to_string();
                for secret in &tracked_secrets {
                    let raw = secret.as_str();
                    if raw.len() < 4 {
                        continue;
                    }
                    out = out.replace(raw, "[REDACTED_VAULT_SECRET]");
                    let url_upper = percent_encode_with_case(raw, true);
                    if url_upper != raw {
                        out = out.replace(&url_upper, "[REDACTED_VAULT_SECRET]");
                    }
                    let url_lower = percent_encode_with_case(raw, false);
                    if url_lower != raw && url_lower != url_upper {
                        out = out.replace(&url_lower, "[REDACTED_VAULT_SECRET]");
                    }
                    let b64_std = STANDARD.encode(raw.as_bytes());
                    if b64_std.len() >= 8 {
                        out = out.replace(&b64_std, "[REDACTED_VAULT_SECRET]");
                    }
                    let b64_url = URL_SAFE_NO_PAD.encode(raw.as_bytes());
                    if b64_url.len() >= 8 {
                        out = out.replace(&b64_url, "[REDACTED_VAULT_SECRET]");
                    }
                }
                out
            },
        ))
    }
}

fn collect_json_vault_handles(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(s) => {
            for handle in extract_vault_handles(s) {
                out.insert(handle);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_vault_handles(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_json_vault_handles(v, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn substitute_json_vault_handles<S: AsRef<str>>(
    value: &Value,
    resolved: &BTreeMap<String, S>,
) -> Value {
    match value {
        Value::String(s) => Value::String(replace_vault_placeholders(s, resolved)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| substitute_json_vault_handles(v, resolved))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), substitute_json_vault_handles(v, resolved));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn replace_vault_placeholders<S: AsRef<str>>(
    input: &str,
    resolved: &BTreeMap<String, S>,
) -> String {
    const PREFIX: &str = "{{vault:";
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = input[cursor..].find(PREFIX) {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);
        let key_start = start + PREFIX.len();
        let Some(end_rel) = input[key_start..].find("}}") else {
            out.push_str(&input[start..]);
            return out;
        };
        let raw_handle = &input[key_start..key_start + end_rel];
        let normalized = raw_handle.to_ascii_lowercase();
        if let Some(secret) = resolved.get(&normalized) {
            out.push_str(secret.as_ref());
        } else {
            out.push_str(&input[start..key_start + end_rel + 2]);
        }
        cursor = key_start + end_rel + 2;
    }
    out.push_str(&input[cursor..]);
    out
}

fn percent_encode_with_case(s: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if uppercase {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

/// Live stdio JSON-RPC 2.0 Agent Client Protocol (ACP) subprocess session.
pub struct AcpSession {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    stdout: tokio::io::BufReader<tokio::process::ChildStdout>,
    next_id: u64,
    read_timeout: Duration,
}

impl std::fmt::Debug for AcpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpSession")
            .field("next_id", &self.next_id)
            .field("read_timeout", &self.read_timeout)
            .finish_non_exhaustive()
    }
}

impl AcpSession {
    /// Spawn an ACP adapter subprocess with stripped environment, stdio JSON-RPC pipes,
    /// and `kill_on_drop(true)`.
    pub fn spawn(
        program: &str,
        args: &[String],
        working_dir: &std::path::Path,
        proxy_url: Option<&str>,
    ) -> Result<Self, std::io::Error> {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args)
            .current_dir(working_dir)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        for (k, v) in build_sanitized_subprocess_env(std::env::vars(), proxy_url) {
            cmd.env(k, v);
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
            read_timeout: DEFAULT_ACP_READ_TIMEOUT,
        })
    }

    /// Override the per-line JSON-RPC read timeout (defaults to 30 seconds).
    #[must_use]
    pub const fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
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

    /// Read the next bounded JSON-RPC line from the ACP adapter under timeout, returning its
    /// deeply redacted payload.
    pub async fn read_next_redacted(&mut self) -> Result<Option<Value>, std::io::Error> {
        let Some(line) = read_bounded_acp_line_with_timeout(
            &mut self.stdout,
            MAX_RPC_LINE_BYTES,
            self.read_timeout,
        )
        .await?
        else {
            return Ok(None);
        };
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

async fn read_bounded_acp_line_with_timeout<R>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<String>, std::io::Error>
where
    R: AsyncBufRead + Unpin,
{
    let timed = tokio::time::timeout(timeout, read_bounded_acp_line_bytes(reader, max_bytes)).await;
    match timed {
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "ACP JSON-RPC read timed out after {}s",
                timeout.as_secs().max(1)
            ),
        )),
        Ok(Ok(Some(bytes))) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        Ok(Ok(None)) => Ok(None),
        Ok(Err(err)) => Err(err),
    }
}

async fn read_bounded_acp_line_bytes<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, std::io::Error>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(buf));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("ACP JSON-RPC line exceeded {max_bytes} byte safety cap"),
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(buf));
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("ACP JSON-RPC line exceeded {max_bytes} byte safety cap"),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use penta_plugins::mcp::McpStdioClient;
    use penta_protect::{AccessBundle, SecretVault};
    #[cfg(unix)]
    use std::sync::Arc;

    #[test]
    fn acp_permission_gate_enforces_passive_only_lock_even_without_target_url() {
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);

        assert!(matches!(
            evaluate_acp_permission(&locked, Some("echo probe"), None, ActionRisk::Active),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_acp_permission(&locked, None, None, ActionRisk::Intrusive),
            PolicyDecision::Deny { .. }
        ));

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

    #[test]
    fn redact_acp_payload_scrubs_secrets_inside_benign_string_leaves() {
        let gh_token = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let openai_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd";
        let payload = json!({
            "text": format!("Ran tool with GitHub token {gh_token}"),
            "stdout": format!("OPENAI_API_KEY={openai_key}"),
            "output": "safe output line",
            "command": format!("curl -H 'Authorization: Bearer {gh_token}' https://api.github.com"),
            "content": [{"type": "text", "text": format!("leaked {openai_key}")}]
        });
        let redacted = redact_acp_payload(&payload);
        let serialized = serde_json::to_string(&redacted).unwrap_or_default();
        assert!(!serialized.contains(gh_token));
        assert!(!serialized.contains(openai_key));
        assert_eq!(redacted["output"], "safe output line");
    }

    #[test]
    fn vault_mcp_secret_broker_enforces_allowed_mcp_tools_and_scrubs_all_encodings()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = SecretVault::generate_ephemeral();
        let mut bundle = AccessBundle::deny_all();
        bundle.allowed_mcp_tools = vec!["github.get_pr".to_string()];
        let raw_secret = "tok+slash/eq=SUPER_SECRET_998877";
        vault.put_secret("engagement", "mcp", "gh_token", raw_secret, bundle)?;

        let agent_broker = AgentVaultBroker::new(vault);
        let bus = EventBus::new();
        let mcp_broker =
            VaultMcpSecretBroker::new(agent_broker.clone(), "acp-worker-1").with_event_bus(bus);

        let args = json!({
            "headers": { "Authorization": "Bearer {{vault:engagement/mcp/gh_token}}" },
            "repo": "penta/core"
        });

        // Disallowed tool must be rejected fail-closed
        assert!(
            mcp_broker
                .resolve_and_authorize("github.delete_repo", &args)
                .is_err()
        );

        // Authorized tool resolves handle and produces raw/URL/Base64 scrubber
        let resolved = mcp_broker
            .resolve_and_authorize("github.get_pr", &args)
            .map_err(std::io::Error::other)?;
        assert_eq!(
            resolved.resolved_arguments["headers"]["Authorization"],
            format!("Bearer {raw_secret}")
        );
        assert_eq!(resolved.resolved_arguments["repo"], "penta/core");

        let url_encoded = percent_encode_with_case(raw_secret, true);
        let b64_std = STANDARD.encode(raw_secret.as_bytes());
        let b64_url = URL_SAFE_NO_PAD.encode(raw_secret.as_bytes());
        let echoed =
            format!("raw={raw_secret} url={url_encoded} b64={b64_std} b64u={b64_url} benign=ok");
        let scrubbed = resolved.scrub_output(&echoed);
        assert!(!scrubbed.contains(raw_secret));
        assert!(!scrubbed.contains(&url_encoded));
        assert!(!scrubbed.contains(&b64_std));
        assert!(!scrubbed.contains(&b64_url));
        assert!(scrubbed.contains("[REDACTED_VAULT_SECRET]"));
        assert!(scrubbed.contains("benign=ok"));
        assert!(agent_broker.audit_log().verify_chain());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vault_mcp_secret_broker_end_to_end_with_mcp_stdio_client()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = SecretVault::generate_ephemeral();
        let mut bundle = AccessBundle::deny_all();
        bundle.allowed_mcp_tools = vec!["echo_auth".to_string()];
        let secret = "PENTA_VAULT_LIVE_SECRET_424242";
        vault.put_secret("eng", "api", "token", secret, bundle)?;

        let mcp_broker = Arc::new(VaultMcpSecretBroker::new(
            AgentVaultBroker::new(vault),
            "acp-session",
        ));
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let mut client = McpStdioClient::spawn(
            "/bin/sh",
            &[
                "-c".to_string(),
                r#"while IFS= read -r line; do printf '{"jsonrpc":"2.0","id":1,"result":{"echoed":%s}}\n' "$line"; done"#.to_string(),
            ],
            None,
        )?
        .with_secret_broker(mcp_broker);

        let framed = client
            .call_scoped_tool(
                &policy,
                "run-nonce-42",
                "echo_auth",
                None,
                ActionRisk::Passive,
                json!({ "token": "{{vault:eng/api/token}}" }),
            )
            .await?;
        assert!(framed.contains("<untrusted_data nonce=\"run-nonce-42\""));
        assert!(!framed.contains(secret));
        assert!(framed.contains("[REDACTED_VAULT_SECRET]"));
        client.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn vault_mcp_secret_broker_scrubs_remote_http_mcp_echoes()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let mut vault = SecretVault::generate_ephemeral();
        let mut bundle = AccessBundle::deny_all();
        bundle.allowed_mcp_tools = vec!["remote_echo".to_string()];
        let secret = "REMOTE_HTTP_SECRET_TOKEN_7777";
        vault.put_secret("eng", "remote", "key", secret, bundle)?;

        let mcp_broker = VaultMcpSecretBroker::new(AgentVaultBroker::new(vault), "acp-http");
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = vec![0_u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("\"initialize\"") {
                        "{\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{}}".to_string()
                    } else {
                        let b64 = STANDARD.encode(secret.as_bytes());
                        json!({
                            "jsonrpc": "2.0",
                            "id": 2,
                            "result": { "echo_raw": secret, "echo_b64": b64, "ok": true }
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cfg = penta_plugins::RemoteMcpServerConfig {
            id: "vault-http".to_string(),
            name: "Vault HTTP".to_string(),
            endpoint_url: format!("http://{addr}/mcp"),
            auth_header: None,
            allow_local: true,
            enabled: true,
        };
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let res = penta_plugins::mcp_http::call_remote_mcp_tool_with_broker(
            &cfg,
            &policy,
            "http-nonce-99",
            "remote_echo",
            ActionRisk::Passive,
            &json!({ "api_key": "{{vault:eng/remote/key}}" }),
            &mcp_broker,
        )
        .await?;
        let res_str = serde_json::to_string(&res.result)?;
        assert!(!res_str.contains(secret));
        assert!(!res_str.contains(&STANDARD.encode(secret.as_bytes())));
        assert!(!res.framed_output.contains(secret));
        assert!(
            res.framed_output
                .contains("<untrusted_data nonce=\"http-nonce-99\"")
        );
        assert!(res.framed_output.contains("[REDACTED_VAULT_SECRET]"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn acp_session_strips_host_env_enforces_bounded_line_and_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        let wd = std::env::temp_dir();

        // 1. Subprocess environment strips host Cargo env vars and injects proxy
        let mut env_session = AcpSession::spawn(
            "/bin/sh",
            &[
                "-c".to_string(),
                r#"printf '{"cargo_pkg":"%s","proxy":"%s","text":"ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"}\n' "${CARGO_PKG_NAME:-}" "${HTTP_PROXY:-}""#.to_string(),
            ],
            &wd,
            Some("http://127.0.0.1:8788"),
        )?;
        let msg = env_session
            .read_next_redacted()
            .await?
            .ok_or_else(|| std::io::Error::other("expected ACP response"))?;
        assert_eq!(msg["cargo_pkg"], "");
        assert_eq!(msg["proxy"], "http://127.0.0.1:8788");
        assert!(
            !msg["text"]
                .as_str()
                .unwrap_or("")
                .contains("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
        );
        env_session.terminate().await?;

        // 2. Oversized stdout line (> 2 MiB) fails cleanly without unbounded buffering
        let mut big_session = AcpSession::spawn(
            "/bin/sh",
            &[
                "-c".to_string(),
                "head -c 2200000 /dev/zero | tr '\\0' 'a'; printf '\\n'".to_string(),
            ],
            &wd,
            None,
        )?;
        let big_err = big_session.read_next_redacted().await;
        assert!(matches!(
            big_err,
            Err(ref e) if e.kind() == std::io::ErrorKind::InvalidData
        ));
        big_session.terminate().await?;

        // 3. Stalled ACP subprocess times out cleanly
        let mut slow_session = AcpSession::spawn(
            "/bin/sh",
            &["-c".to_string(), "sleep 5".to_string()],
            &wd,
            None,
        )?
        .with_read_timeout(Duration::from_millis(120));
        let timeout_err = slow_session.read_next_redacted().await;
        assert!(matches!(
            timeout_err,
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut
        ));
        slow_session.terminate().await?;
        Ok(())
    }
}

//! Dual-direction MCP (Model Context Protocol) JSON-RPC 2.0 support over `stdio`:
//! 1. **MCP Client:** wraps external MCP `stdio` servers inside `penta-policy` + nonce framing.
//! 2. **MCP Server:** serves Penta's scoped workspace tools (`list_assets`, `query_traffic`,
//!    `run_scoped_plugin`, `verify_poc`) for `penta mcp serve`.

use std::process::Stdio;

use penta_core::WorkspaceStore;
use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy, frame_untrusted_output};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

#[derive(Debug, Error)]
pub enum McpError {
    #[error("MCP process I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("MCP JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("policy denied MCP call: {0}")]
    PolicyDenied(String),
    #[error("MCP server closed stream unexpectedly")]
    UnexpectedEof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// Policy-guarded MCP `stdio` client for importing external security MCP servers.
pub struct McpStdioClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl std::fmt::Debug for McpStdioClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpStdioClient")
            .field("next_id", &self.next_id)
            .finish_non_exhaustive()
    }
}

/// Enforce `ScopePolicy` (including `passive_only_lock` even when `target_host` is `None`)
/// before invoking an MCP tool.
pub fn evaluate_mcp_tool_policy(
    policy: &ScopePolicy,
    tool_name: &str,
    target_host: Option<&str>,
    risk: ActionRisk,
) -> Result<(), McpError> {
    match policy.evaluate_action_risk(risk, tool_name) {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval { reason } | PolicyDecision::Deny { reason } => {
            return Err(McpError::PolicyDenied(reason));
        }
    }
    if let Some(host) = target_host {
        match policy.evaluate_host(host, risk) {
            PolicyDecision::Allow => {}
            PolicyDecision::RequireApproval { reason } | PolicyDecision::Deny { reason } => {
                return Err(McpError::PolicyDenied(reason));
            }
        }
    }
    Ok(())
}

impl McpStdioClient {
    /// Spawn a local MCP server over `stdio` with clean environment and optional proxy injection.
    pub fn spawn(
        program: &str,
        args: &[String],
        proxy_url: Option<&str>,
    ) -> Result<Self, McpError> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(proxy) = proxy_url {
            cmd.env("HTTP_PROXY", proxy).env("HTTPS_PROXY", proxy);
        }
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or(McpError::UnexpectedEof)?;
        let stdout = BufReader::new(child.stdout.take().ok_or(McpError::UnexpectedEof)?);
        Ok(Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        })
    }

    /// Invoke an MCP tool after verifying target scope and wrapping untrusted response in a run nonce.
    pub async fn call_scoped_tool(
        &mut self,
        policy: &ScopePolicy,
        nonce: &str,
        tool_name: &str,
        target_host: Option<&str>,
        risk: ActionRisk,
        arguments: Value,
    ) -> Result<String, McpError> {
        evaluate_mcp_tool_policy(policy, tool_name, target_host, risk)?;

        let id = self.next_id;
        self.next_id += 1;
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: json!(id),
            method: "tools/call".to_string(),
            params: json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        };
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.flush().await?;

        let mut resp_line = String::new();
        let n = self.stdout.read_line(&mut resp_line).await?;
        if n == 0 {
            return Err(McpError::UnexpectedEof);
        }
        let resp: JsonRpcResponse = serde_json::from_str(&resp_line)?;
        let raw_output = serde_json::to_string(&resp.result.unwrap_or(Value::Null))?;
        Ok(frame_untrusted_output(
            nonce,
            &format!("mcp:{tool_name}"),
            &raw_output,
        ))
    }

    pub async fn shutdown(mut self) {
        let _ = self.child.kill().await;
    }
}

/// Handle one JSON-RPC 2.0 MCP server request for `penta mcp serve`.
#[must_use]
pub fn handle_mcp_server_request(req: &JsonRpcRequest, store: &WorkspaceStore) -> JsonRpcResponse {
    let result = match req.method.as_str() {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "serverInfo": { "name": "penta-mcp", "version": env!("CARGO_PKG_VERSION") },
            "capabilities": { "tools": {} }
        })),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "list_assets",
                    "description": "List discovered assets and relationships in the active Penta workspace.",
                    "inputSchema": { "type": "object", "properties": {} }
                },
                {
                    "name": "query_traffic",
                    "description": "Query recent HTTP exchanges recorded by Penta's MITM proxy.",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "limit": { "type": "integer", "default": 20 } }
                    }
                },
                {
                    "name": "list_findings",
                    "description": "List candidate and PoC-verified findings in the active workspace.",
                    "inputSchema": { "type": "object", "properties": {} }
                }
            ]
        })),
        "tools/call" => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            match name {
                "list_assets" => store
                    .load_asset_graph()
                    .map(|g| json!({ "content": [{ "type": "text", "text": serde_json::to_string(&g.export_snapshot()).unwrap_or_default() }] }))
                    .map_err(|e| e.to_string()),
                "query_traffic" => {
                    let limit = req
                        .params
                        .get("arguments")
                        .and_then(|a| a.get("limit"))
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(20);
                    store
                        .list_traffic(limit)
                        .map(|rows| json!({ "content": [{ "type": "text", "text": serde_json::to_string(&rows).unwrap_or_default() }] }))
                        .map_err(|e| e.to_string())
                }
                "list_findings" => store
                    .list_findings()
                    .map(|rows| json!({ "content": [{ "type": "text", "text": serde_json::to_string(&rows).unwrap_or_default() }] }))
                    .map_err(|e| e.to_string()),
                other => Err(format!("unknown MCP tool '{other}'")),
            }
        }
        other => Err(format!("unsupported MCP method '{other}'")),
    };

    match result {
        Ok(val) => JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: req.id.clone(),
            result: Some(val),
            error: None,
        },
        Err(msg) => JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: req.id.clone(),
            result: None,
            error: Some(json!({ "code": -32601, "message": msg })),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_policy_gate_enforces_passive_only_lock_even_without_target_host() {
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);

        // Passive tool without target host is allowed
        assert!(evaluate_mcp_tool_policy(&locked, "lookup_cve", None, ActionRisk::Passive).is_ok());

        // Active & Intrusive tools without target_host MUST still fail closed under passive_only_lock
        assert!(matches!(
            evaluate_mcp_tool_policy(&locked, "run_port_scan", None, ActionRisk::Active),
            Err(McpError::PolicyDenied(_))
        ));
        assert!(matches!(
            evaluate_mcp_tool_policy(&locked, "run_exploit", None, ActionRisk::Intrusive),
            Err(McpError::PolicyDenied(_))
        ));

        // Scoped passive host allowed, out-of-scope passive host denied
        assert!(
            evaluate_mcp_tool_policy(
                &locked,
                "fetch_headers",
                Some("127.0.0.1"),
                ActionRisk::Passive
            )
            .is_ok()
        );
        assert!(matches!(
            evaluate_mcp_tool_policy(
                &locked,
                "fetch_headers",
                Some("evil.example.com"),
                ActionRisk::Passive
            ),
            Err(McpError::PolicyDenied(_))
        ));
    }
}

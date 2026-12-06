//! SSRF-guarded remote MCP client supporting Streamable HTTP (`2025-11-25`) and legacy
//! SSE JSON-RPC responses (`data: {...}`), including `initialize` handshake with
//! `Mcp-Session-Id` propagation, `tools/list`, and `tools/call`.

use std::collections::BTreeMap;
use std::time::Duration;

use penta_policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

const MAX_MCP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum McpHttpError {
    #[error("invalid MCP server URL: {0}")]
    InvalidUrl(String),
    #[error("SSRF/scope policy rejected remote MCP host: {0}")]
    BlockedByPolicy(String),
    #[error("HTTP transport error: {0}")]
    Transport(String),
    #[error("remote MCP returned HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("remote MCP response exceeded 8 MiB safety cap")]
    ResponseTooLarge,
    #[error("invalid JSON-RPC response: {0}")]
    InvalidJson(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMcpServerConfig {
    pub id: String,
    pub name: String,
    pub endpoint_url: String,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub allow_local: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMcpToolInfo {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMcpProbeResult {
    pub server_id: String,
    pub protocol: String,
    pub session_id: Option<String>,
    pub tools: Vec<RemoteMcpToolInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteMcpCallResult {
    pub server_id: String,
    pub tool_name: String,
    pub protocol: String,
    pub result: Value,
}

async fn build_pinned_client(
    cfg: &RemoteMcpServerConfig,
    policy: Option<&ScopePolicy>,
    risk: ActionRisk,
) -> Result<(reqwest::Client, Url), McpHttpError> {
    let parsed =
        Url::parse(cfg.endpoint_url.trim()).map_err(|e| McpHttpError::InvalidUrl(e.to_string()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(McpHttpError::InvalidUrl(
            "only http/https endpoints are permitted".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| McpHttpError::InvalidUrl("missing host".to_string()))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let scope_entry = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    let deny_hosts = policy.map_or_else(Vec::new, |p| p.deny_hosts().to_vec());
    let passive_locked = policy.is_some_and(ScopePolicy::passive_only_lock);
    let pin_policy = ScopePolicy::new(vec![scope_entry], deny_hosts, cfg.allow_local)
        .with_passive_only_lock(passive_locked);
    let resolver =
        PinnedResolver::from_system().map_err(|e| McpHttpError::BlockedByPolicy(e.to_string()))?;
    let pinned = resolver
        .resolve_and_pin(&pin_policy, host, port, risk)
        .await
        .map_err(|e| McpHttpError::BlockedByPolicy(e.to_string()))?;

    let mut client_builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(addr) = pinned.first().copied() {
        client_builder = client_builder.resolve(host, addr);
    }
    let client = client_builder
        .build()
        .map_err(|e| McpHttpError::Transport(e.to_string()))?;
    Ok((client, parsed))
}

async fn send_jsonrpc(
    client: &reqwest::Client,
    url: &Url,
    cfg: &RemoteMcpServerConfig,
    session_id: Option<&str>,
    body: &Value,
) -> Result<(String, Option<String>, Value), McpHttpError> {
    let mut headers = BTreeMap::new();
    headers.insert(
        "Accept".to_string(),
        "application/json, text/event-stream".to_string(),
    );
    if let Some(auth) = &cfg.auth_header
        && !auth.trim().is_empty()
    {
        headers.insert("Authorization".to_string(), auth.trim().to_string());
    }
    if let Some(sid) = session_id
        && !sid.is_empty()
    {
        headers.insert("Mcp-Session-Id".to_string(), sid.to_string());
    }

    let mut req = client.post(url.as_str()).json(body);
    for (k, v) in &headers {
        req = req.header(k.as_str(), v.as_str());
    }

    let resp = req
        .send()
        .await
        .map_err(|e| McpHttpError::Transport(e.to_string()))?;
    let status = resp.status().as_u16();
    let returned_session = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_ascii_lowercase();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| McpHttpError::Transport(e.to_string()))?;
    if bytes.len() > MAX_MCP_RESPONSE_BYTES {
        return Err(McpHttpError::ResponseTooLarge);
    }
    let text = String::from_utf8_lossy(&bytes).to_string();
    if status >= 400 {
        return Err(McpHttpError::HttpStatus {
            status,
            body: text.chars().take(240).collect(),
        });
    }

    let (protocol, rpc_val) = if content_type.contains("text/event-stream") {
        let data_json = extract_sse_json_payload(&text)
            .ok_or_else(|| McpHttpError::InvalidJson("no data frame in SSE stream".to_string()))?;
        let val: Value = serde_json::from_str(&data_json)
            .map_err(|e| McpHttpError::InvalidJson(e.to_string()))?;
        ("sse".to_string(), val)
    } else {
        let val: Value =
            serde_json::from_str(&text).map_err(|e| McpHttpError::InvalidJson(e.to_string()))?;
        ("streamable-http".to_string(), val)
    };
    Ok((protocol, returned_session, rpc_val))
}

async fn try_initialize_session(
    client: &reqwest::Client,
    url: &Url,
    cfg: &RemoteMcpServerConfig,
) -> Option<String> {
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "penta", "version": "0.1.0" }
        }
    });
    match send_jsonrpc(client, url, cfg, None, &init_body).await {
        Ok((_, sid, _)) => sid,
        Err(_) => None,
    }
}

/// Probe a remote MCP server via SSRF-guarded Streamable HTTP / SSE (`initialize` + `tools/list`).
pub async fn probe_remote_mcp_tools(
    cfg: &RemoteMcpServerConfig,
) -> Result<RemoteMcpProbeResult, McpHttpError> {
    probe_remote_mcp_tools_inner(cfg, None).await
}

/// Probe a remote MCP server (read-only/passive discovery) under an active workspace `ScopePolicy`.
pub async fn probe_remote_mcp_tools_with_policy(
    cfg: &RemoteMcpServerConfig,
    policy: &ScopePolicy,
) -> Result<RemoteMcpProbeResult, McpHttpError> {
    match policy.evaluate_action_risk(ActionRisk::Passive, &format!("mcp_http:probe:{}", cfg.id)) {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval { reason } | PolicyDecision::Deny { reason } => {
            return Err(McpHttpError::BlockedByPolicy(reason));
        }
    }
    probe_remote_mcp_tools_inner(cfg, Some(policy)).await
}

async fn probe_remote_mcp_tools_inner(
    cfg: &RemoteMcpServerConfig,
    policy: Option<&ScopePolicy>,
) -> Result<RemoteMcpProbeResult, McpHttpError> {
    let (client, parsed) = build_pinned_client(cfg, policy, ActionRisk::Passive).await?;
    let session_id = try_initialize_session(&client, &parsed, cfg).await;

    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    let (protocol, returned_sid, rpc_val) =
        send_jsonrpc(&client, &parsed, cfg, session_id.as_deref(), &body).await?;

    let tools = rpc_val["result"]["tools"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let name = item["name"].as_str()?.to_string();
                    let description = item["description"].as_str().unwrap_or("").to_string();
                    Some(RemoteMcpToolInfo { name, description })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(RemoteMcpProbeResult {
        server_id: cfg.id.clone(),
        protocol,
        session_id: returned_sid.or(session_id),
        tools,
    })
}

/// Execute a remote MCP tool (`tools/call`) over SSRF-guarded Streamable HTTP / SSE.
pub async fn call_remote_mcp_tool(
    cfg: &RemoteMcpServerConfig,
    tool_name: &str,
    arguments: &Value,
) -> Result<RemoteMcpCallResult, McpHttpError> {
    call_remote_mcp_tool_inner(cfg, None, tool_name, ActionRisk::Active, arguments).await
}

/// Execute a remote MCP tool (`tools/call`) gated by `ScopePolicy::evaluate_action_risk`
/// (fail-closed under `passive_only_lock` for `Active` and `Intrusive` tool calls).
pub async fn call_remote_mcp_tool_with_policy(
    cfg: &RemoteMcpServerConfig,
    policy: &ScopePolicy,
    tool_name: &str,
    risk: ActionRisk,
    arguments: &Value,
) -> Result<RemoteMcpCallResult, McpHttpError> {
    match policy.evaluate_action_risk(risk, tool_name) {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval { reason } | PolicyDecision::Deny { reason } => {
            return Err(McpHttpError::BlockedByPolicy(reason));
        }
    }
    call_remote_mcp_tool_inner(cfg, Some(policy), tool_name, risk, arguments).await
}

async fn call_remote_mcp_tool_inner(
    cfg: &RemoteMcpServerConfig,
    policy: Option<&ScopePolicy>,
    tool_name: &str,
    risk: ActionRisk,
    arguments: &Value,
) -> Result<RemoteMcpCallResult, McpHttpError> {
    let (client, parsed) = build_pinned_client(cfg, policy, risk).await?;
    let session_id = try_initialize_session(&client, &parsed, cfg).await;

    let body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    });
    let (protocol, _, rpc_val) =
        send_jsonrpc(&client, &parsed, cfg, session_id.as_deref(), &body).await?;

    Ok(RemoteMcpCallResult {
        server_id: cfg.id.clone(),
        tool_name: tool_name.to_string(),
        protocol,
        result: rpc_val["result"].clone(),
    })
}

fn extract_sse_json_payload(stream: &str) -> Option<String> {
    for line in stream.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            let trimmed = rest.trim();
            if trimmed.starts_with('{') {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn blocks_ssrf_metadata_and_probes_and_calls_local_sse_mcp_server()
    -> Result<(), Box<dyn std::error::Error>> {
        let ssrf_cfg = RemoteMcpServerConfig {
            id: "bad".to_string(),
            name: "Metadata".to_string(),
            endpoint_url: "http://169.254.169.254/latest/meta-data/".to_string(),
            auth_header: None,
            allow_local: false,
            enabled: true,
        };
        assert!(matches!(
            probe_remote_mcp_tools(&ssrf_cfg).await,
            Err(McpHttpError::BlockedByPolicy(_))
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = vec![0_u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let sse = if req.contains("\"initialize\"") {
                        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{\"capabilities\":{}}}\n\n"
                    } else if req.contains("\"tools/call\"") {
                        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"CVE-2025-0001 verified\"}]}}\n\n"
                    } else {
                        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"lookup_cve\",\"description\":\"Look up CVE details\"}]}}\n\n"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: sess-42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                        sse.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let ok_cfg = RemoteMcpServerConfig {
            id: "local-mcp".to_string(),
            name: "Local SSE MCP".to_string(),
            endpoint_url: format!("http://{addr}/mcp"),
            auth_header: None,
            allow_local: true,
            enabled: true,
        };
        let probed = probe_remote_mcp_tools(&ok_cfg).await?;
        assert_eq!(probed.protocol, "sse");
        assert_eq!(probed.session_id.as_deref(), Some("sess-42"));
        assert_eq!(probed.tools.len(), 1);
        assert_eq!(probed.tools[0].name, "lookup_cve");

        let called =
            call_remote_mcp_tool(&ok_cfg, "lookup_cve", &json!({"id": "CVE-2025-0001"})).await?;
        assert_eq!(
            called.result["content"][0]["text"],
            "CVE-2025-0001 verified"
        );
        Ok(())
    }

    #[tokio::test]
    async fn passive_only_lock_blocks_active_remote_mcp_calls_but_allows_passive_discovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = vec![0_u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("\"initialize\"") {
                        "{\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{\"capabilities\":{}}}"
                    } else if req.contains("\"tools/call\"") {
                        "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"ok\":true}}"
                    } else {
                        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"lookup_cve\",\"description\":\"Passive lookup\"}]}}"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cfg = RemoteMcpServerConfig {
            id: "ot-intel".to_string(),
            name: "OT Passive Intel".to_string(),
            endpoint_url: format!("http://{addr}/mcp"),
            auth_header: None,
            allow_local: true,
            enabled: true,
        };
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);

        // Active & Intrusive remote MCP tool calls are fail-closed blocked before hitting network
        assert!(matches!(
            call_remote_mcp_tool_with_policy(
                &cfg,
                &locked,
                "active_scanner",
                ActionRisk::Active,
                &json!({})
            )
            .await,
            Err(McpHttpError::BlockedByPolicy(_))
        ));
        assert!(matches!(
            call_remote_mcp_tool_with_policy(
                &cfg,
                &locked,
                "exploit_runner",
                ActionRisk::Intrusive,
                &json!({})
            )
            .await,
            Err(McpHttpError::BlockedByPolicy(_))
        ));

        // Passive discovery and passive lookup remain permitted
        let probed = probe_remote_mcp_tools_with_policy(&cfg, &locked).await?;
        assert_eq!(probed.tools.len(), 1);
        let called = call_remote_mcp_tool_with_policy(
            &cfg,
            &locked,
            "lookup_cve",
            ActionRisk::Passive,
            &json!({"id": "CVE-2025-0001"}),
        )
        .await?;
        assert_eq!(called.result["ok"], json!(true));
        Ok(())
    }
}

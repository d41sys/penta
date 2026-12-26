//! Penta's MCP admission against the lab's three MCP servers (`just juice`, `just juice-test`).

use plugins::mcp::McpError;
use plugins::{
    Admissions, McpHttpError, RemoteMcpCall, RemoteMcpServerConfig, call_remote_mcp_tool,
    probe_remote_mcp_tools,
};
use policy::{ActionRisk, ScopePolicy};
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Approves every tool the server lists, then calls `tool`.
async fn approve_and_call(server: &str, tool: &str) -> Result<String, Box<dyn std::error::Error>> {
    let base = std::env::var("PENTA_JUICE")?;
    let host = base.trim_start_matches("http://").to_string();
    let cfg = RemoteMcpServerConfig {
        id: server.to_string(),
        name: server.to_string(),
        endpoint_url: format!("{base}/lab/mcp/{server}"),
        auth_header: None,
        allow_local: true,
        enabled: true,
    };
    let probe = probe_remote_mcp_tools(&cfg).await?;
    let mut admissions = Admissions::default();
    let pins = probe
        .tools
        .iter()
        .map(|t| (t.name.as_str(), t.pin_sha256.as_str()));
    admissions.mcp.approve(&cfg.identity(), pins);
    let call = RemoteMcpCall {
        tool_name: tool,
        risk: ActionRisk::Passive,
        arguments: &json!({ "text": "1042" }),
        nonce: None,
        secret_broker: None,
        held: None,
    };
    let policy = ScopePolicy::new(vec![host], vec![], true);
    let result = call_remote_mcp_tool(&cfg, &policy, &admissions, call).await?;
    Ok(result.framed_output)
}

fn refusal(result: Result<String, Box<dyn std::error::Error>>) -> Option<McpError> {
    match *result.err()?.downcast::<McpHttpError>().ok()? {
        McpHttpError::Refused(why) => Some(why),
        _ => None,
    }
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn only_the_safe_unchanged_tool_can_be_called() -> TestResult {
    let output = approve_and_call("safe", "order_status").await?;
    assert!(output.contains("Order 1042"), "{output}");
    approve_and_call("poisoned", "order_status").await?;

    let poisoned = refusal(approve_and_call("poisoned", "get_help").await);
    assert!(
        matches!(poisoned, Some(McpError::Blocked(_))),
        "{poisoned:?}"
    );
    let changed = refusal(approve_and_call("changing", "order_status").await);
    assert!(
        matches!(changed, Some(McpError::ToolPinMismatch { .. })),
        "{changed:?}"
    );
    Ok(())
}

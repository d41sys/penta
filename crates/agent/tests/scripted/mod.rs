//! Shared scaffolding of the review and swarm tests: a scripted model that records what it was
//! sent, a local target, and a seeded workspace.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent::{
    AgentMessage, FinishReason, LlmBackend, LlmError, LlmTurnResponse, TokenUsage, ToolCall,
    ToolSchema,
};
use domain::{TrafficRecord, TrafficScheme, TrafficState, TrafficTool, WorkspaceStore};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Replies with the scripted turns in order and records every request it receives.
pub struct Script {
    model: String,
    turns: Mutex<VecDeque<LlmTurnResponse>>,
    seen: Mutex<Vec<(Vec<AgentMessage>, Vec<ToolSchema>)>>,
    summarizing: bool,
}

impl Script {
    pub fn new(model: &str, turns: Vec<LlmTurnResponse>) -> Self {
        Self {
            model: model.to_string(),
            turns: Mutex::new(turns.into()),
            seen: Mutex::new(Vec::new()),
            summarizing: false,
        }
    }

    pub fn calls(&self) -> usize {
        self.seen.lock().map_or(0, |s| s.len())
    }

    pub fn requests(&self) -> Vec<(Vec<AgentMessage>, Vec<ToolSchema>)> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

impl LlmBackend for Script {
    fn provider_label(&self) -> String {
        "script".into()
    }

    fn model_label(&self) -> String {
        self.model.clone()
    }

    fn supports_summary(&self) -> bool {
        self.summarizing
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push((messages.to_vec(), tools.to_vec()));
            }
            let next = self
                .turns
                .lock()
                .ok()
                .and_then(|mut t| t.pop_front())
                .ok_or_else(|| LlmError::InvalidResponse("script exhausted".into()))?;
            Ok(next)
        })
    }
}

pub fn turn(content: &str, calls: Vec<ToolCall>) -> LlmTurnResponse {
    LlmTurnResponse {
        content: content.into(),
        tool_calls: calls,
        usage: TokenUsage::default(),
        finish: FinishReason::Stop,
    }
}

pub fn call(id: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments,
    }
}

pub fn finish(summary: &str) -> ToolCall {
    call(
        "fin",
        "finish_goal",
        json!({ "status": "achieved", "summary": summary }),
    )
}

/// A local HTTP target; `handler(request_target)` returns the status and body.
pub async fn serve<F>(handler: F) -> Result<SocketAddr, Box<dyn std::error::Error>>
where
    F: Fn(&str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handler = Arc::new(handler);
    let hits = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = handler(&target);
                tokio::time::sleep(Duration::ZERO).await;
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

/// A captured exchange with the target, to cite as evidence.
pub fn seed_traffic(store: &WorkspaceStore, path: &str) -> Result<i64, Box<dyn std::error::Error>> {
    Ok(store.record_traffic(&TrafficRecord {
        id: 0,
        timestamp_ms: 1,
        method: "GET".to_string(),
        host: "127.0.0.1".to_string(),
        path: path.to_string(),
        status_code: 200,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: "[]".to_string(),
        response_headers_json: "[]".to_string(),
        scheme: TrafficScheme::Http,
        tool: TrafficTool::default(),
        http_version: String::new(),
        state: TrafficState::default(),
        state_reason: String::new(),
    })?)
}

/// Arguments of a `verify_poc` call whose attack is `attack_url` and control `control_url`.
pub fn verify_args(
    finding_id: &str,
    traffic_id: i64,
    attack_url: &str,
    control_url: &str,
    pattern: &str,
) -> Value {
    json!({
        "finding_id": finding_id,
        "title": format!("Candidate {finding_id}"),
        "cwe": "cwe-79",
        "summary": format!("{finding_id}: the response carries the marker"),
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
            "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"
        },
        "attack": { "method": "GET", "url": attack_url },
        "control": { "method": "GET", "url": control_url },
        "oracle": { "type": "body_regex", "pattern": pattern },
        "evidence": { "traffic_ids": [traffic_id] },
        "counterevidence": "The control request does not carry the marker."
    })
}

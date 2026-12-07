//! Provider-agnostic LLM client (Anthropic, OpenAI-compatible, Ollama) and model-tier router.

use penta_policy::frame_untrusted_output;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

const MAX_ERROR_PREVIEW_CHARS: usize = 512;

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("HTTP request error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid provider base URL: {0}")]
    InvalidBaseUrl(String),
    #[error("provider returned unexpected payload: {0}")]
    InvalidResponse(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProviderKind {
    Anthropic,
    OpenAiCompatible,
    Ollama,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelProfile {
    pub id: String,
    pub provider: LlmProviderKind,
    pub base_url: String,
    pub model: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskTier {
    FastLocal,
    Frontier,
}

/// Routes cheap/frequent tasks (Mentor explanations, summaries) to fast/local models
/// and complex reasoning (attack chains, exploit planning) to frontier models.
#[derive(Debug, Clone)]
pub struct ModelRouter {
    pub fast_profile: ModelProfile,
    pub frontier_profile: ModelProfile,
}

impl ModelRouter {
    #[must_use]
    pub fn select(&self, tier: TaskTier) -> &ModelProfile {
        match tier {
            TaskTier::FastLocal => &self.fast_profile,
            TaskTier::Frontier => &self.frontier_profile,
        }
    }

    /// Execute a single completion request with untrusted target data strictly enclosed in a per-run nonce.
    pub async fn complete_with_untrusted_context(
        &self,
        tier: TaskTier,
        api_key: Option<&str>,
        nonce: &str,
        system_prompt: &str,
        untrusted_source: &str,
        untrusted_content: &str,
    ) -> Result<String, LlmError> {
        let profile = self.select(tier);
        let validated_url = validate_provider_base_url(&profile.base_url)?;
        let framed = frame_untrusted_output(nonce, untrusted_source, untrusted_content);
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;

        let body = match profile.provider {
            LlmProviderKind::Anthropic => json!({
                "model": profile.model,
                "max_tokens": 1024,
                "system": system_prompt,
                "messages": [{ "role": "user", "content": framed }]
            }),
            LlmProviderKind::OpenAiCompatible => json!({
                "model": profile.model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": framed }
                ]
            }),
            LlmProviderKind::Ollama => json!({
                "model": profile.model,
                "stream": false,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": framed }
                ]
            }),
        };

        let mut req = client.post(validated_url).json(&body);
        let clean_key = api_key.map(str::trim).filter(|k| !k.is_empty());
        match profile.provider {
            LlmProviderKind::Anthropic => {
                req = req.header("anthropic-version", "2023-06-01");
                if let Some(key) = clean_key {
                    req = req.header("x-api-key", key);
                }
            }
            LlmProviderKind::OpenAiCompatible | LlmProviderKind::Ollama => {
                if let Some(key) = clean_key {
                    req = req.bearer_auth(key);
                }
            }
        }

        let resp: Value = req.send().await?.error_for_status()?.json().await?;
        extract_text(&resp, profile.provider)
            .ok_or_else(|| LlmError::InvalidResponse(truncate_preview(&resp.to_string())))
    }
}

fn validate_provider_base_url(raw: &str) -> Result<Url, LlmError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| LlmError::InvalidBaseUrl(format!("malformed URL '{trimmed}': {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(LlmError::InvalidBaseUrl(format!(
            "scheme must be http or https, got '{}'",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(LlmError::InvalidBaseUrl("URL missing host".to_string()));
    }
    Ok(parsed)
}

fn truncate_preview(raw: &str) -> String {
    let mut iter = raw.chars();
    let preview: String = iter.by_ref().take(MAX_ERROR_PREVIEW_CHARS).collect();
    if iter.next().is_some() {
        format!("{preview}...[truncated]")
    } else {
        preview
    }
}

fn extract_text(val: &Value, provider: LlmProviderKind) -> Option<String> {
    match provider {
        LlmProviderKind::Anthropic => {
            let blocks = val.get("content")?.as_array()?;
            extract_text_from_blocks(blocks)
        }
        LlmProviderKind::OpenAiCompatible => extract_openai_choices_text(val),
        LlmProviderKind::Ollama => extract_openai_choices_text(val).or_else(|| {
            let content = val.get("message")?.get("content")?;
            extract_message_content(content)
        }),
    }
}

fn extract_openai_choices_text(val: &Value) -> Option<String> {
    let content = val
        .get("choices")?
        .as_array()?
        .first()?
        .get("message")?
        .get("content")?;
    extract_message_content(content)
}

fn extract_message_content(content: &Value) -> Option<String> {
    if let Some(s) = content.as_str() {
        return Some(s.to_owned());
    }
    if let Some(blocks) = content.as_array() {
        return extract_text_from_blocks(blocks);
    }
    None
}

fn extract_text_from_blocks(blocks: &[Value]) -> Option<String> {
    let mut out = String::new();
    let mut found = false;
    for block in blocks {
        let block_type = block.get("type").and_then(Value::as_str);
        if block_type.is_none_or(|t| t == "text")
            && let Some(text) = block.get("text").and_then(Value::as_str)
        {
            out.push_str(text);
            found = true;
        }
    }
    found.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn extract_text_handles_anthropic_thinking_openai_multipart_and_ollama_native() {
        let anthropic_thinking = json!({
            "content": [
                { "type": "thinking", "thinking": "internal chain of thought" },
                { "type": "tool_use", "id": "tu_1", "name": "http_get", "input": {} },
                { "type": "text", "text": "Confirmed " },
                { "type": "text", "text": "finding." }
            ]
        });
        assert_eq!(
            extract_text(&anthropic_thinking, LlmProviderKind::Anthropic),
            Some("Confirmed finding.".to_string())
        );

        let anthropic_no_text = json!({
            "content": [{ "type": "thinking", "thinking": "only thinking" }]
        });
        assert_eq!(
            extract_text(&anthropic_no_text, LlmProviderKind::Anthropic),
            None
        );

        let openai_multipart = json!({
            "choices": [{
                "message": {
                    "content": [
                        { "type": "text", "text": "Part A. " },
                        { "type": "text", "text": "Part B." }
                    ]
                }
            }]
        });
        assert_eq!(
            extract_text(&openai_multipart, LlmProviderKind::OpenAiCompatible),
            Some("Part A. Part B.".to_string())
        );

        let ollama_native = json!({
            "message": { "role": "assistant", "content": "Native Ollama response" }
        });
        assert_eq!(
            extract_text(&ollama_native, LlmProviderKind::Ollama),
            Some("Native Ollama response".to_string())
        );
    }

    #[tokio::test]
    async fn complete_rejects_non_http_base_url() {
        let profile = ModelProfile {
            id: "bad".to_string(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: "file:///etc/passwd".to_string(),
            model: "test".to_string(),
        };
        let router = ModelRouter {
            fast_profile: profile.clone(),
            frontier_profile: profile,
        };
        let err = router
            .complete_with_untrusted_context(
                TaskTier::FastLocal,
                None,
                "nonce-1",
                "sys",
                "src",
                "body",
            )
            .await;
        assert!(matches!(err, Err(LlmError::InvalidBaseUrl(_))));
    }

    #[tokio::test]
    async fn anthropic_sends_version_without_key_skips_blank_key_and_ollama_sets_stream_false()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        tokio::spawn(async move {
            for idx in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0_u8; 16 * 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();
                if let Ok(mut guard) = captured_clone.lock() {
                    guard.push(raw_req);
                }
                let body = match idx {
                    0 => json!({
                        "content": [
                            { "type": "thinking", "thinking": "hmm" },
                            { "type": "text", "text": "anthropic-ok" }
                        ]
                    })
                    .to_string(),
                    1 => json!({
                        "message": { "role": "assistant", "content": "ollama-ok" }
                    })
                    .to_string(),
                    _ => json!({ "unexpected": "X".repeat(2048) }).to_string(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let router = ModelRouter {
            fast_profile: ModelProfile {
                id: "ollama".to_string(),
                provider: LlmProviderKind::Ollama,
                base_url: format!("http://{addr}/api/chat"),
                model: "llama3".to_string(),
            },
            frontier_profile: ModelProfile {
                id: "anthropic".to_string(),
                provider: LlmProviderKind::Anthropic,
                base_url: format!("http://{addr}/v1/messages"),
                model: "claude-sonnet".to_string(),
            },
        };

        // 1. Anthropic with whitespace-only key still sends anthropic-version and omits x-api-key
        let a_res = router
            .complete_with_untrusted_context(
                TaskTier::Frontier,
                Some("   "),
                "n1",
                "sys",
                "http",
                "hello",
            )
            .await?;
        assert_eq!(a_res, "anthropic-ok");

        // 2. Ollama sends stream: false and parses native message.content
        let o_res = router
            .complete_with_untrusted_context(
                TaskTier::FastLocal,
                None,
                "n2",
                "sys",
                "http",
                "hello",
            )
            .await?;
        assert_eq!(o_res, "ollama-ok");

        // 3. Oversized unexpected payload produces truncated InvalidResponse
        let err = router
            .complete_with_untrusted_context(
                TaskTier::FastLocal,
                None,
                "n3",
                "sys",
                "http",
                "hello",
            )
            .await;
        match err {
            Err(LlmError::InvalidResponse(preview)) => {
                assert!(preview.ends_with("...[truncated]"));
                assert!(preview.len() < 600);
            }
            other => {
                return Err(format!("expected truncated InvalidResponse, got {other:?}").into());
            }
        }

        let reqs = captured.lock().map_err(|_| "mutex poisoned")?.clone();
        assert_eq!(reqs.len(), 3);
        let req0_low = reqs[0].to_ascii_lowercase();
        assert!(req0_low.contains("anthropic-version: 2023-06-01"));
        assert!(!req0_low.contains("x-api-key:"));
        assert!(reqs[1].contains("\"stream\":false"));
        Ok(())
    }
}

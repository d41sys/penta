//! Provider-agnostic LLM types and helpers (Anthropic, OpenAI-compatible, Ollama).

use crate::budget::BudgetError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

const MAX_ERROR_PREVIEW_CHARS: usize = 512;
/// Hard upper bound on non-streaming LLM JSON response payloads (16 MiB).
pub(crate) const MAX_LLM_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) async fn read_bounded_json_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Value, LlmError> {
    if resp.status().is_redirection() {
        return Err(LlmError::InvalidResponse(format!(
            "LLM provider redirect refused (HTTP {})",
            resp.status()
        )));
    }
    if let Some(overflow) = context_overflow_in(&mut resp).await {
        return Err(overflow);
    }
    resp = resp.error_for_status()?;
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(LlmError::InvalidResponse(format!(
            "LLM JSON response Content-Length ({len} bytes) exceeded maximum limit of {max_bytes} bytes"
        )));
    }
    let mut raw = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if raw.len().saturating_add(chunk.len()) > max_bytes {
            return Err(LlmError::InvalidResponse(format!(
                "LLM JSON response exceeded maximum limit of {max_bytes} bytes"
            )));
        }
        raw.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&raw)
        .map_err(|e| LlmError::InvalidResponse(format!("invalid LLM JSON response: {e}")))
}

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("HTTP request error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid provider base URL: {0}")]
    InvalidBaseUrl(String),
    #[error("provider returned unexpected payload: {0}")]
    InvalidResponse(String),
    /// The request was larger than the model's context window.
    #[error("context window exceeded: {0}")]
    ContextOverflow(String),
    /// A Global Stop ended it.
    #[error("{0}")]
    Stopped(#[from] policy::stop::Stopped),
    /// Not sent: the workspace's data stays local, and this would have left.
    #[error("{0}")]
    LocalOnly(String),
    /// Not sent: it could not be recorded first.
    #[error("{0}")]
    Unrecorded(String),
    /// Not sent: the spending limit cannot pay for it.
    #[error("{0}")]
    Budget(#[from] BudgetError),
}

/// Most bytes of a provider error body read to tell a context overflow from other failures.
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// A context overflow, when `status` and `body` say the request outgrew the model's window.
/// Rate-limit and quota replies are left alone: they also mention tokens.
pub(crate) fn classify_http_error(status: reqwest::StatusCode, body: &str) -> Option<LlmError> {
    if !matches!(status.as_u16(), 400 | 413 | 422) {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    const NOT_OVERFLOW: [&str; 6] = [
        "rate limit",
        "rate_limit",
        "quota",
        "tokens per min",
        "requests per",
        "too many requests",
    ];
    if NOT_OVERFLOW.iter().any(|m| lower.contains(m)) {
        return None;
    }
    const OVERFLOW: [&str; 9] = [
        "context_length_exceeded",
        "context length",
        "context window",
        "maximum context",
        "prompt is too long",
        "input is too long",
        "too many tokens",
        "request_too_large",
        "reduce the length of the messages",
    ];
    // "exceeds the maximum" alone also names string- and array-length limits.
    let overflow = status.as_u16() == 413
        || OVERFLOW.iter().any(|m| lower.contains(m))
        || (lower.contains("exceeds the maximum") && lower.contains("token"));
    overflow.then(|| {
        LlmError::ContextOverflow(format!("HTTP {status}: {}", truncate_preview(body.trim())))
    })
}

/// Reads the error body of a `400`/`413`/`422` reply and returns the context overflow it
/// reports, if any. The reply stays usable for `error_for_status`.
pub(crate) async fn context_overflow_in(resp: &mut reqwest::Response) -> Option<LlmError> {
    if !matches!(resp.status().as_u16(), 400 | 413 | 422) {
        return None;
    }
    let mut raw = Vec::new();
    while raw.len() < MAX_ERROR_BODY_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => raw.extend_from_slice(&chunk),
            _ => break,
        }
    }
    classify_http_error(resp.status(), &String::from_utf8_lossy(&raw))
}

/// What a model takes in and writes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelLimits {
    /// Tokens of context window.
    pub context_tokens: u64,
    /// Most tokens one reply may carry.
    pub max_output_tokens: u32,
}

/// The reply cap of a model that is not in the table: a lower one cuts off long PoCs and
/// reports.
pub const MIN_OUTPUT_TOKENS: u32 = 8192;

impl ModelLimits {
    /// For models not in the table.
    pub const DEFAULT: Self = Self {
        context_tokens: 128_000,
        max_output_tokens: MIN_OUTPUT_TOKENS,
    };

    /// The limits of `model`, by name. A wrong entry is a soft failure: set
    /// `ModelProfile::limits_override`.
    #[must_use]
    pub fn for_model(provider: LlmProviderKind, model: &str) -> Self {
        let m = model.to_ascii_lowercase();
        // Context window and the provider's real output cap. A reply cap above what a model
        // takes is a hard HTTP 400, so listed models carry their exact cap; only unlisted
        // models get the `MIN_OUTPUT_TOKENS` default.
        let (context_tokens, max_output_tokens) = if m.contains("claude") {
            if m.contains("claude-3-5") {
                (200_000, 8192)
            } else if m.contains("claude-3-7") {
                (200_000, 64_000)
            } else if m.contains("claude-3") {
                (200_000, 4096)
            } else {
                (200_000, 16_384)
            }
        } else if m.contains("gpt-4.1") {
            (1_000_000, 32_768)
        } else if m.contains("gpt-5") {
            (400_000, 32_768)
        } else if m.contains("gpt-4o") {
            (128_000, 16_384)
        } else if m.contains("gpt-4-32k") {
            (32_768, 4096)
        } else if m.contains("gpt-4-turbo") || m.contains("gpt-4-1106") || m.contains("gpt-4-0125")
        {
            (128_000, 4096)
        } else if m.starts_with("gpt-4") {
            (8192, 4096)
        } else if ["o1", "o3", "o4"].iter().any(|p| m.starts_with(p)) {
            (200_000, 32_768)
        } else if m.contains("gemini") {
            (1_000_000, 32_768)
        } else if provider == LlmProviderKind::Ollama {
            (32_768, MIN_OUTPUT_TOKENS)
        } else {
            return Self::DEFAULT;
        };
        Self {
            context_tokens,
            max_output_tokens,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProviderKind {
    Anthropic,
    OpenAiCompatible,
    Ollama,
}

/// How hard a reasoning model is asked to think. Sent as `reasoning_effort` to OpenAI-compatible
/// and Ollama endpoints; Anthropic's extended thinking is not used, so it is left out there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Puts the effort on a request body for `provider`, where the provider has the field.
    pub(crate) fn apply(effort: Option<Self>, provider: LlmProviderKind, body: &mut Value) {
        if let (Some(effort), Some(obj)) = (effort, body.as_object_mut())
            && matches!(
                provider,
                LlmProviderKind::OpenAiCompatible | LlmProviderKind::Ollama
            )
        {
            obj.insert("reasoning_effort".to_string(), json!(effort.as_str()));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelProfile {
    pub id: String,
    pub provider: LlmProviderKind,
    pub base_url: String,
    pub model: String,
    /// Replaces the built-in limits of `model`.
    #[serde(default)]
    pub limits_override: Option<ModelLimits>,
}

impl ModelProfile {
    /// The limits of this profile's model: the override, else the built-in table.
    #[must_use]
    pub fn limits(&self) -> ModelLimits {
        self.limits_override
            .unwrap_or_else(|| ModelLimits::for_model(self.provider, &self.model))
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomous::{AgentMessage, HttpLlmBackend, LlmBackend, LlmTurnResponse};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn complete(
        provider: LlmProviderKind,
        base_url: String,
        key: Option<&str>,
    ) -> Result<LlmTurnResponse, LlmError> {
        let profile = ModelProfile {
            id: "t".to_string(),
            provider,
            base_url,
            model: "model".to_string(),
            limits_override: None,
        };
        let ask = [AgentMessage::User {
            content: "hello".to_string(),
        }];
        HttpLlmBackend::new(
            profile,
            key.map(str::to_string),
            crate::ModelGate::outside_any_workspace("test"),
        )
        .complete(&ask, &[])
        .await
    }

    #[tokio::test]
    async fn anthropic_sends_version_and_skips_a_blank_key_and_ollama_does_not_stream()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        tokio::spawn(async move {
            for body in [
                json!({ "content": [{ "type": "text", "text": "anthropic-ok" }] }),
                json!({ "choices": [{ "message": { "content": "ollama-ok" } }] }),
            ] {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0_u8; 16 * 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if let Ok(mut guard) = captured_clone.lock() {
                    guard.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                let body = body.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let anthropic = complete(
            LlmProviderKind::Anthropic,
            format!("http://{addr}/v1/messages"),
            Some("   "),
        )
        .await?;
        assert_eq!(anthropic.content, "anthropic-ok");
        let ollama = complete(
            LlmProviderKind::Ollama,
            format!("http://{addr}/api/chat"),
            None,
        )
        .await?;
        assert_eq!(ollama.content, "ollama-ok");

        let reqs = captured.lock().map_err(|_| "mutex poisoned")?.clone();
        assert_eq!(reqs.len(), 2);
        let first = reqs[0].to_ascii_lowercase();
        assert!(first.contains("anthropic-version: 2023-06-01"));
        assert!(!first.contains("x-api-key:"));
        assert!(reqs[1].contains("\"stream\":false"));
        Ok(())
    }

    #[tokio::test]
    async fn complete_refuses_redirects_without_leaking_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let target_listener = TcpListener::bind("127.0.0.1:0").await?;
        let target_addr = target_listener.local_addr()?;
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_clone = Arc::clone(&target_hits);
        let target_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = target_listener.accept().await {
                target_hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").await?;
        let redirect_addr = redirect_listener.local_addr()?;
        let redirect_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = redirect_listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let err = complete(
            LlmProviderKind::Anthropic,
            format!("http://{redirect_addr}/v1/messages"),
            Some("sk-ant-secret"),
        )
        .await;
        redirect_srv.await?;
        target_srv.abort();

        assert!(
            matches!(err, Err(LlmError::InvalidResponse(ref msg)) if msg.contains("redirect")),
            "expected redirect refusal, got {err:?}"
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirect target must never be contacted"
        );
        Ok(())
    }

    #[tokio::test]
    async fn complete_rejects_oversized_json_response() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let chunk_data = vec![b'A'; 64 * 1024];
                let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
                // Stream slightly more than MAX_LLM_JSON_RESPONSE_BYTES without allocating it all at once
                let chunks_needed = (MAX_LLM_JSON_RESPONSE_BYTES / chunk_data.len()) + 2;
                for _ in 0..chunks_needed {
                    if sock.write_all(chunk_hdr.as_bytes()).await.is_err()
                        || sock.write_all(&chunk_data).await.is_err()
                        || sock.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        });

        let err = complete(
            LlmProviderKind::OpenAiCompatible,
            format!("http://{addr}/v1/chat/completions"),
            Some("sk-test"),
        )
        .await;
        let _ = srv.await;

        assert!(
            matches!(err, Err(LlmError::InvalidResponse(ref msg)) if msg.contains("maximum limit")),
            "expected oversized JSON rejection, got {err:?}"
        );
        Ok(())
    }

    #[test]
    fn only_token_limits_count_as_context_overflow() {
        let bad = reqwest::StatusCode::BAD_REQUEST;
        assert!(
            classify_http_error(bad, "messages exceeds the maximum length of 100 characters")
                .is_none()
        );
        assert!(classify_http_error(bad, "input exceeds the maximum number of tokens").is_some());
        assert!(classify_http_error(bad, "context_length_exceeded").is_some());
        assert!(classify_http_error(bad, "Rate limit: too many tokens per min").is_none());
    }
}

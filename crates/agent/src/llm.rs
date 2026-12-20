//! Provider-agnostic LLM client (Anthropic, OpenAI-compatible, Ollama) and model-tier router.

use policy::frame_untrusted_output;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

use crate::routing::ModelRole;

const MAX_ERROR_PREVIEW_CHARS: usize = 512;
/// Hard upper bound on non-streaming LLM JSON response payloads (16 MiB).
pub(crate) const MAX_LLM_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn build_llm_http_client(
    timeout: std::time::Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
}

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
    /// The model cannot do what its role needs (no tool calling, a window too small for the
    /// agent loop).
    #[error("{0}")]
    Unsuitable(String),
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
        } else if m.contains("gpt-4.5") || m.contains("gpt-4o") {
            (128_000, 16_384)
        } else if m.contains("gpt-4-32k") {
            (32_768, 4096)
        } else if m.contains("gpt-4-turbo")
            || m.contains("gpt-4-vision")
            || m.contains("gpt-4-1106")
            || m.contains("gpt-4-0125")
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

/// What a model can do beyond the window and reply cap in [`ModelLimits`].
///
/// `None` leaves the answer to the built-in guess from the model name and URL; a value is the
/// operator's word and wins. `offensive_suitable` has no guess: only the operator can say the
/// model does not refuse authorised exploit work.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelCapabilities {
    /// The model takes tool schemas and answers with tool calls, which the agent loop needs.
    pub tool_calling: Option<bool>,
    /// The model reads images.
    pub vision: Option<bool>,
    /// The model runs on this machine or its network rather than at a hosted provider.
    pub local: Option<bool>,
    /// The operator marked the model as one that does not refuse authorised exploit work.
    pub offensive_suitable: bool,
}

impl ModelCapabilities {
    /// Whether `model` takes tools. Nothing in a model's name says so reliably, so an unset
    /// value is `true`; a model that cannot call tools is marked in Settings.
    #[must_use]
    pub fn tool_calling(&self, _provider: LlmProviderKind, _model: &str) -> bool {
        self.tool_calling.unwrap_or(true)
    }

    /// Whether `model` reads images, by name (without a `vendor/` prefix) unless set.
    #[must_use]
    pub fn vision(&self, model: &str) -> bool {
        self.vision.unwrap_or_else(|| {
            let lower = model.to_ascii_lowercase();
            let m = lower.rsplit('/').next().unwrap_or(&lower);
            let reasoning_with_images = m.starts_with("o4")
                || (m.starts_with("o3") && !m.starts_with("o3-mini"))
                || (m.starts_with("o1")
                    && !m.starts_with("o1-mini")
                    && !m.starts_with("o1-preview"));
            let hosted =
                (m.contains("claude") && !m.contains("claude-2") && !m.contains("instant"))
                    || m.contains("gpt-4o")
                    || m.contains("gpt-4.1")
                    || m.contains("gpt-4.5")
                    || m.contains("gpt-4-turbo")
                    || m.contains("gpt-5")
                    || m.contains("gemini")
                    || m.contains("llama-4")
                    || m.contains("llama4")
                    || m.contains("gemma-3")
                    || m.contains("gemma3")
                    || m.contains("mistral-small3.1")
                    || m.contains("mistral-small-3.1");
            hosted
                || reasoning_with_images
                || ["vision", "llava", "-vl", "pixtral", "minicpm-v"]
                    .iter()
                    .any(|tag| m.contains(tag))
        })
    }

    /// Whether the model runs locally: Ollama, or an endpoint on a loopback, private or
    /// `.local` host, unless set.
    #[must_use]
    pub fn is_local(&self, provider: LlmProviderKind, base_url: &str) -> bool {
        self.local
            .unwrap_or_else(|| provider == LlmProviderKind::Ollama || is_local_endpoint(base_url))
    }
}

fn is_local_endpoint(base_url: &str) -> bool {
    let Ok(url) = Url::parse(base_url.trim()) else {
        return false;
    };
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => {
            let name = name.to_ascii_lowercase();
            name == "localhost" || name.ends_with(".local") || name.ends_with(".localhost")
        }
        None => false,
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
    #[serde(default)]
    pub capabilities: ModelCapabilities,
}

impl ModelProfile {
    /// The limits of this profile's model: the override, else the built-in table.
    #[must_use]
    pub fn limits(&self) -> ModelLimits {
        self.limits_override
            .unwrap_or_else(|| ModelLimits::for_model(self.provider, &self.model))
    }

    #[must_use]
    pub fn tool_calling(&self) -> bool {
        self.capabilities.tool_calling(self.provider, &self.model)
    }

    #[must_use]
    pub fn vision(&self) -> bool {
        self.capabilities.vision(&self.model)
    }

    #[must_use]
    pub fn is_local(&self) -> bool {
        self.capabilities.is_local(self.provider, &self.base_url)
    }

    #[must_use]
    pub fn offensive_suitable(&self) -> bool {
        self.capabilities.offensive_suitable
    }
}

/// One model per role for single-shot completions that frame untrusted target data: the fast
/// model for explanations and summaries, the default one, and the reasoning one.
#[derive(Debug, Clone)]
pub struct ModelRouter {
    pub smol: ModelProfile,
    pub default: ModelProfile,
    pub reasoning: ModelProfile,
}

impl ModelRouter {
    #[must_use]
    pub fn select(&self, role: ModelRole) -> &ModelProfile {
        match role {
            ModelRole::Smol => &self.smol,
            ModelRole::Default => &self.default,
            ModelRole::Reasoning => &self.reasoning,
        }
    }

    /// Execute a single completion request with untrusted target data strictly enclosed in a per-run nonce.
    pub async fn complete_with_untrusted_context(
        &self,
        role: ModelRole,
        api_key: Option<&str>,
        nonce: &str,
        system_prompt: &str,
        untrusted_source: &str,
        untrusted_content: &str,
    ) -> Result<String, LlmError> {
        let profile = self.select(role);
        profile
            .check_role(role)
            .map_err(|e| LlmError::Unsuitable(e.to_string()))?;
        let validated_url = validate_provider_base_url(&profile.base_url)?;
        let framed = frame_untrusted_output(nonce, untrusted_source, untrusted_content);
        let client = build_llm_http_client(std::time::Duration::from_secs(30))?;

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

        let http_resp = req.send().await?;
        let resp = read_bounded_json_response(http_resp, MAX_LLM_JSON_RESPONSE_BYTES).await?;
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
            limits_override: None,
            capabilities: crate::llm::ModelCapabilities::default(),
        };
        let router = ModelRouter {
            smol: profile.clone(),
            default: profile.clone(),
            reasoning: profile,
        };
        let err = router
            .complete_with_untrusted_context(ModelRole::Smol, None, "nonce-1", "sys", "src", "body")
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

        let ollama = ModelProfile {
            id: "ollama".to_string(),
            provider: LlmProviderKind::Ollama,
            base_url: format!("http://{addr}/api/chat"),
            model: "llama3".to_string(),
            limits_override: None,
            capabilities: crate::llm::ModelCapabilities::default(),
        };
        let router = ModelRouter {
            smol: ollama.clone(),
            default: ollama,
            reasoning: ModelProfile {
                id: "anthropic".to_string(),
                provider: LlmProviderKind::Anthropic,
                base_url: format!("http://{addr}/v1/messages"),
                model: "claude-sonnet".to_string(),
                limits_override: None,
                capabilities: crate::llm::ModelCapabilities::default(),
            },
        };

        // 1. Anthropic with whitespace-only key still sends anthropic-version and omits x-api-key
        let a_res = router
            .complete_with_untrusted_context(
                ModelRole::Reasoning,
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
            .complete_with_untrusted_context(ModelRole::Smol, None, "n2", "sys", "http", "hello")
            .await?;
        assert_eq!(o_res, "ollama-ok");

        // 3. Oversized unexpected payload produces truncated InvalidResponse
        let err = router
            .complete_with_untrusted_context(ModelRole::Smol, None, "n3", "sys", "http", "hello")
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

        let profile = ModelProfile {
            id: "ant".to_string(),
            provider: LlmProviderKind::Anthropic,
            base_url: format!("http://{redirect_addr}/v1/messages"),
            model: "claude-sonnet".to_string(),
            limits_override: None,
            capabilities: crate::llm::ModelCapabilities::default(),
        };
        let router = ModelRouter {
            smol: profile.clone(),
            default: profile.clone(),
            reasoning: profile,
        };

        let err = router
            .complete_with_untrusted_context(
                ModelRole::Reasoning,
                Some("sk-ant-secret"),
                "nonce-redir",
                "sys",
                "src",
                "body",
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

        let profile = ModelProfile {
            id: "oa".to_string(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: format!("http://{addr}/v1/chat/completions"),
            model: "gpt-test".to_string(),
            limits_override: None,
            capabilities: crate::llm::ModelCapabilities::default(),
        };
        let router = ModelRouter {
            smol: profile.clone(),
            default: profile.clone(),
            reasoning: profile,
        };
        let err = router
            .complete_with_untrusted_context(
                ModelRole::Smol,
                Some("sk-test"),
                "nonce-big",
                "sys",
                "src",
                "body",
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

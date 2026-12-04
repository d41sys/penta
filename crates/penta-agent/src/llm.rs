//! Provider-agnostic LLM client (Anthropic, OpenAI-compatible, Ollama) and model-tier router.

use penta_policy::frame_untrusted_output;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("HTTP request error: {0}")]
    Http(#[from] reqwest::Error),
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
            LlmProviderKind::OpenAiCompatible | LlmProviderKind::Ollama => json!({
                "model": profile.model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": framed }
                ]
            }),
        };

        let mut req = client.post(&profile.base_url).json(&body);
        if let Some(key) = api_key {
            match profile.provider {
                LlmProviderKind::Anthropic => {
                    req = req
                        .header("x-api-key", key)
                        .header("anthropic-version", "2023-06-01");
                }
                LlmProviderKind::OpenAiCompatible | LlmProviderKind::Ollama => {
                    req = req.bearer_auth(key);
                }
            }
        }

        let resp: Value = req.send().await?.error_for_status()?.json().await?;
        extract_text(&resp, profile.provider)
            .ok_or_else(|| LlmError::InvalidResponse(resp.to_string()))
    }
}

fn extract_text(val: &Value, provider: LlmProviderKind) -> Option<String> {
    match provider {
        LlmProviderKind::Anthropic => val
            .get("content")?
            .as_array()?
            .first()?
            .get("text")?
            .as_str()
            .map(ToOwned::to_owned),
        LlmProviderKind::OpenAiCompatible | LlmProviderKind::Ollama => val
            .get("choices")?
            .as_array()?
            .first()?
            .get("message")?
            .get("content")?
            .as_str()
            .map(ToOwned::to_owned),
    }
}

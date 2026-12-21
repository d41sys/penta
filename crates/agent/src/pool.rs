//! Multi-provider LLM failover pool with persisted circuit-breaker health state,
//! live SSE token streaming (OpenAI & Anthropic), and safe-window failover telemetry
//! inspired by ARTEX (`llmpool/pool.go`, `llmpool/health.go`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use domain::WorkspaceStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::autonomous::{
    AgentMessage, FinishReason, HttpLlmBackend, LlmBackend, LlmTurnResponse, TokenUsage, ToolCall,
    ToolSchema, parse_provider_response, provider_request_body,
};
use crate::llm::{
    LlmError, LlmProviderKind, ModelCapabilities, ModelLimits, ModelProfile, ReasoningEffort,
    build_llm_http_client, context_overflow_in,
};
use crate::refusal::{RefusalKind, detect_refusal, follows_denial};
use crate::routing::ModelRole;

const COOLDOWN_LADDER_MS: &[i64] = &[60_000, 300_000, 1_800_000];
const RATE_LIMIT_BACKOFF_MS: &[i64] = &[15_000, 30_000, 60_000];
const SOFT_TRIP_THRESHOLD: u32 = 3;

/// Hard upper bound on total bytes read from a single streaming LLM response (8 MiB).
pub const MAX_SSE_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Hard upper bound on total HTTP chunks read from a single streaming LLM response.
pub const MAX_SSE_CHUNKS: usize = 16_384;
/// Hard upper bound on a single buffered SSE line before newline (512 KiB).
pub const MAX_SSE_LINE_BYTES: usize = 512 * 1024;

/// Callback invoked incrementally as streaming tokens arrive from an LLM provider.
pub type StreamCallback = Arc<dyn Fn(AgentStreamChunk) + Send + Sync>;

/// Incremental token delta emitted during live SSE streaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStreamChunk {
    pub delta_text: String,
    pub provider: String,
    pub model: String,
    pub done: bool,
}

/// Exact per-turn execution and failover telemetry recorded by `LlmPool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolTurnTelemetry {
    pub provider: String,
    pub model: String,
    pub latency_ms: u64,
    pub failover_from: Option<String>,
    pub attempt_count: usize,
    pub status: String,
    /// Every model that refused this turn before the one that answered, in order.
    #[serde(default)]
    pub refusals: Vec<RefusalRecord>,
}

/// A model that declined the turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusalRecord {
    pub provider: String,
    pub model: String,
    pub kind: RefusalKind,
    pub excerpt: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmPoolEntry {
    pub id: String,
    pub name: String,
    pub provider: LlmProviderKind,
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: u32,
    /// Replaces the built-in limits of `model`.
    #[serde(default)]
    pub limits_override: Option<ModelLimits>,
    #[serde(default)]
    pub capabilities: ModelCapabilities,
}

impl LlmPoolEntry {
    /// The profile an HTTP backend is opened with.
    #[must_use]
    pub fn profile(&self) -> ModelProfile {
        ModelProfile {
            id: self.id.clone(),
            provider: self.provider,
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            limits_override: self.limits_override,
            capabilities: self.capabilities,
        }
    }

    /// The limits of this entry's model: the override, else the built-in table.
    #[must_use]
    pub fn limits(&self) -> ModelLimits {
        self.limits_override
            .unwrap_or_else(|| ModelLimits::for_model(self.provider, &self.model))
    }
}

impl std::fmt::Debug for LlmPoolEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmPoolEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("enabled", &self.enabled)
            .field("priority", &self.priority)
            .field("limits_override", &self.limits_override)
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureClass {
    AuthOrQuota,
    RateLimited,
    Transient,
}

fn classify_llm_error(err: &LlmError) -> FailureClass {
    match err {
        LlmError::Http(req_err) => match req_err.status().map(|s| s.as_u16()) {
            Some(401..=403) => FailureClass::AuthOrQuota,
            Some(429) => FailureClass::RateLimited,
            Some(500..=599) => FailureClass::Transient,
            _ if req_err.is_timeout() || req_err.is_connect() => FailureClass::Transient,
            _ => classify_error_message(&req_err.to_string()),
        },
        LlmError::InvalidResponse(msg) => classify_error_message(msg),
        LlmError::InvalidBaseUrl(_) => FailureClass::AuthOrQuota,
        LlmError::ContextOverflow(_) => FailureClass::Transient,
        LlmError::Unsuitable(_) => FailureClass::AuthOrQuota,
    }
}

fn classify_error_message(msg: &str) -> FailureClass {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("429")
        || lower.contains("too many requests")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
    {
        FailureClass::RateLimited
    } else if lower.contains("401")
        || lower.contains("402")
        || lower.contains("403")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("invalid api key")
    {
        FailureClass::AuthOrQuota
    } else {
        FailureClass::Transient
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerStatus {
    pub profile_id: String,
    pub consecutive_failures: u32,
    pub trip_count: u32,
    pub open_until_ms: i64,
    pub is_open: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BreakerRecord {
    consecutive_failures: u32,
    trip_count: u32,
    open_until_ms: i64,
    last_error: Option<String>,
}

/// Thread-safe circuit-breaker registry with `1m -> 5m -> 30m` cooldown ladder.
#[derive(Debug, Clone, Default)]
pub struct BreakerRegistry {
    records: Arc<Mutex<HashMap<String, BreakerRecord>>>,
}

impl BreakerRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_open_at(&self, profile_id: &str, now_ms: i64) -> bool {
        let map = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(profile_id)
            .is_some_and(|r| r.open_until_ms > now_ms)
    }

    pub fn record_success(&self, profile_id: &str) {
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(profile_id);
    }

    /// Record a backend error. Auth/quota errors trip immediately; transient errors soft-trip
    /// after `SOFT_TRIP_THRESHOLD` consecutive failures.
    pub fn record_failure(
        &self,
        profile_id: &str,
        err_msg: &str,
        immediate_trip: bool,
        now_ms: i64,
    ) {
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rec = map.entry(profile_id.to_string()).or_default();
        rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
        rec.last_error = Some(err_msg.chars().take(240).collect());

        if immediate_trip || rec.consecutive_failures >= SOFT_TRIP_THRESHOLD {
            let idx = usize::try_from(rec.trip_count)
                .unwrap_or(COOLDOWN_LADDER_MS.len() - 1)
                .min(COOLDOWN_LADDER_MS.len() - 1);
            let cooldown = COOLDOWN_LADDER_MS[idx];
            rec.trip_count = rec.trip_count.saturating_add(1);
            rec.open_until_ms = now_ms.saturating_add(cooldown);
            // Counted into this trip: the half-open probe after the cooldown starts fresh, so
            // one blip after recovery does not bench the profile again (ARTEX `Trip`).
            rec.consecutive_failures = 0;
        }
    }

    /// Record an HTTP 429 rate-limit response using a bounded exponential rate-limit backoff
    /// ladder (`15s -> 30s -> 60s`) or explicit `retry_after_ms` hint so the pool fails over
    /// immediately without hammering the rate-limited provider.
    pub fn record_rate_limit(
        &self,
        profile_id: &str,
        err_msg: &str,
        retry_after_ms: Option<i64>,
        now_ms: i64,
    ) {
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rec = map.entry(profile_id.to_string()).or_default();
        rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
        rec.last_error = Some(err_msg.chars().take(240).collect());

        let idx = usize::try_from(rec.trip_count)
            .unwrap_or(RATE_LIMIT_BACKOFF_MS.len() - 1)
            .min(RATE_LIMIT_BACKOFF_MS.len() - 1);
        let backoff = retry_after_ms
            .map(|ms| ms.clamp(1_000, 300_000))
            .unwrap_or(RATE_LIMIT_BACKOFF_MS[idx]);
        rec.trip_count = rec.trip_count.saturating_add(1);
        rec.open_until_ms = now_ms.saturating_add(backoff);
    }

    pub fn reset(&self, profile_id: &str) {
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(profile_id);
    }

    /// Persist circuit breaker state into SQLite `workspace_kv` so cooldowns survive restarts.
    pub fn save_to_store(&self, store: &WorkspaceStore) {
        let map = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Ok(json_str) = serde_json::to_string(&*map) {
            let _ = store.set_kv("llm_breakers_json", &json_str, now_ms());
        }
    }

    /// Restore persisted circuit breaker states from SQLite `workspace_kv`.
    pub fn load_from_store(&self, store: &WorkspaceStore) {
        if let Ok(Some(raw)) = store.get_kv("llm_breakers_json")
            && let Ok(parsed) = serde_json::from_str::<HashMap<String, BreakerRecord>>(&raw)
        {
            let mut map = self
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *map = parsed;
        }
    }

    #[must_use]
    pub fn snapshot(&self, profile_ids: &[String], now_ms: i64) -> Vec<BreakerStatus> {
        let map = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        profile_ids
            .iter()
            .map(|id| {
                if let Some(rec) = map.get(id) {
                    BreakerStatus {
                        profile_id: id.clone(),
                        consecutive_failures: rec.consecutive_failures,
                        trip_count: rec.trip_count,
                        open_until_ms: rec.open_until_ms,
                        is_open: rec.open_until_ms > now_ms,
                        last_error: rec.last_error.clone(),
                    }
                } else {
                    BreakerStatus {
                        profile_id: id.clone(),
                        consecutive_failures: 0,
                        trip_count: 0,
                        open_until_ms: 0,
                        is_open: false,
                        last_error: None,
                    }
                }
            })
            .collect()
    }
}

#[derive(Debug, Default)]
struct PartialToolCall {
    id: String,
    name: String,
    arguments_raw: String,
    initial_input: Option<Value>,
}

/// Strictly bounded Server-Sent Events (SSE) parser supporting OpenAI Chat Completions
/// and Anthropic Messages streaming frames.
#[derive(Debug)]
pub struct SseStreamParser {
    provider_kind: LlmProviderKind,
    provider_label: String,
    model_label: String,
    max_total_bytes: usize,
    max_chunks: usize,
    max_line_bytes: usize,
    total_bytes: usize,
    chunk_count: usize,
    line_buf: Vec<u8>,
    last_event_type: Option<String>,
    content: String,
    tool_calls: BTreeMap<usize, PartialToolCall>,
    usage: TokenUsage,
    saw_done: bool,
    finish: FinishReason,
    /// The model streamed its own `refusal` text.
    refused: bool,
    emitted_any: bool,
}

impl SseStreamParser {
    #[must_use]
    pub fn new(
        provider_kind: LlmProviderKind,
        provider_label: impl Into<String>,
        model_label: impl Into<String>,
    ) -> Self {
        Self::with_limits(
            provider_kind,
            provider_label,
            model_label,
            MAX_SSE_TOTAL_BYTES,
            MAX_SSE_CHUNKS,
            MAX_SSE_LINE_BYTES,
        )
    }

    #[must_use]
    pub fn with_limits(
        provider_kind: LlmProviderKind,
        provider_label: impl Into<String>,
        model_label: impl Into<String>,
        max_total_bytes: usize,
        max_chunks: usize,
        max_line_bytes: usize,
    ) -> Self {
        Self {
            provider_kind,
            provider_label: provider_label.into(),
            model_label: model_label.into(),
            max_total_bytes: max_total_bytes.max(1),
            max_chunks: max_chunks.max(1),
            max_line_bytes: max_line_bytes.max(64),
            total_bytes: 0,
            chunk_count: 0,
            line_buf: Vec::new(),
            last_event_type: None,
            content: String::new(),
            tool_calls: BTreeMap::new(),
            usage: TokenUsage::default(),
            saw_done: false,
            finish: FinishReason::Stop,
            refused: false,
            emitted_any: false,
        }
    }

    #[must_use]
    pub const fn emitted_any(&self) -> bool {
        self.emitted_any
    }

    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[must_use]
    pub const fn chunk_count(&self) -> usize {
        self.chunk_count
    }

    /// Feed a raw byte chunk from `reqwest::Response::chunk().await` and emit any parsed token deltas.
    pub fn feed_bytes(
        &mut self,
        bytes: &[u8],
        on_chunk: Option<&(dyn Fn(AgentStreamChunk) + Send + Sync)>,
    ) -> Result<(), LlmError> {
        self.chunk_count = self.chunk_count.saturating_add(1);
        if self.chunk_count > self.max_chunks {
            return Err(LlmError::InvalidResponse(format!(
                "SSE stream exceeded maximum chunk count ({})",
                self.max_chunks
            )));
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes.len());
        if self.total_bytes > self.max_total_bytes {
            return Err(LlmError::InvalidResponse(format!(
                "SSE stream exceeded maximum byte limit ({})",
                self.max_total_bytes
            )));
        }

        let mut start = 0_usize;
        while let Some(rel_pos) = bytes[start..].iter().position(|&b| b == b'\n') {
            let end = start + rel_pos;
            let piece = &bytes[start..end];
            if self.line_buf.len().saturating_add(piece.len()) > self.max_line_bytes {
                return Err(LlmError::InvalidResponse(format!(
                    "SSE line exceeded maximum length ({})",
                    self.max_line_bytes
                )));
            }
            self.line_buf.extend_from_slice(piece);
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            self.process_line(&line, on_chunk)?;
            start = end + 1;
        }

        let remainder = &bytes[start..];
        if !remainder.is_empty() {
            if self.line_buf.len().saturating_add(remainder.len()) > self.max_line_bytes {
                return Err(LlmError::InvalidResponse(format!(
                    "SSE line exceeded maximum length ({})",
                    self.max_line_bytes
                )));
            }
            self.line_buf.extend_from_slice(remainder);
        }

        Ok(())
    }

    /// Finalize the stream at EOF, rejecting truncated streams that ended without completion.
    pub fn finish(
        mut self,
        on_chunk: Option<&(dyn Fn(AgentStreamChunk) + Send + Sync)>,
    ) -> Result<LlmTurnResponse, LlmError> {
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let trailing = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            self.process_line(&trailing, on_chunk)?;
        }

        if !self.saw_done {
            return Err(LlmError::InvalidResponse(
                "SSE stream terminated before completion marker".to_string(),
            ));
        }

        if let Some(cb) = on_chunk {
            cb(AgentStreamChunk {
                delta_text: String::new(),
                provider: self.provider_label.clone(),
                model: self.model_label.clone(),
                done: true,
            });
        }

        let tool_calls: Vec<ToolCall> = self
            .tool_calls
            .into_values()
            .filter(|tc| !tc.name.is_empty())
            .map(|tc| {
                let arguments = if !tc.arguments_raw.trim().is_empty() {
                    // Undecodable text stays a string: the loop tells the model it is not an object.
                    serde_json::from_str(&tc.arguments_raw)
                        .unwrap_or_else(|_| Value::String(tc.arguments_raw.clone()))
                } else {
                    tc.initial_input.unwrap_or_else(|| json!({}))
                };
                ToolCall {
                    id: if tc.id.is_empty() {
                        "tc".to_string()
                    } else {
                        tc.id
                    },
                    name: tc.name,
                    arguments,
                }
            })
            .collect();

        let finish = if self.refused && tool_calls.is_empty() {
            FinishReason::Refusal
        } else {
            self.finish
        };
        Ok(LlmTurnResponse {
            content: self.content,
            tool_calls,
            usage: self.usage,
            finish,
        })
    }

    fn process_line(
        &mut self,
        line: &str,
        on_chunk: Option<&(dyn Fn(AgentStreamChunk) + Send + Sync)>,
    ) -> Result<(), LlmError> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            self.last_event_type = None;
            return Ok(());
        }
        if trimmed.starts_with(':') {
            return Ok(());
        }
        if let Some(event_name) = trimmed.strip_prefix("event:") {
            let name = event_name.trim();
            if !name.is_empty() {
                self.last_event_type = Some(name.to_string());
                if self.provider_kind == LlmProviderKind::Anthropic && name == "message_stop" {
                    self.saw_done = true;
                }
            }
            return Ok(());
        }
        let Some(raw_data) = trimmed.strip_prefix("data:") else {
            return Ok(());
        };
        let payload = raw_data.trim();
        if payload.is_empty() {
            return Ok(());
        }

        match self.provider_kind {
            LlmProviderKind::OpenAiCompatible | LlmProviderKind::Ollama => {
                self.process_openai_payload(payload, on_chunk)
            }
            LlmProviderKind::Anthropic => self.process_anthropic_payload(payload, on_chunk),
        }
    }

    fn emit_delta(
        &mut self,
        delta: &str,
        on_chunk: Option<&(dyn Fn(AgentStreamChunk) + Send + Sync)>,
    ) {
        if delta.is_empty() {
            return;
        }
        self.content.push_str(delta);
        self.emitted_any = true;
        if let Some(cb) = on_chunk {
            cb(AgentStreamChunk {
                delta_text: delta.to_string(),
                provider: self.provider_label.clone(),
                model: self.model_label.clone(),
                done: false,
            });
        }
    }

    fn process_openai_payload(
        &mut self,
        payload: &str,
        on_chunk: Option<&(dyn Fn(AgentStreamChunk) + Send + Sync)>,
    ) -> Result<(), LlmError> {
        if payload == "[DONE]" {
            self.saw_done = true;
            return Ok(());
        }
        let val: Value = serde_json::from_str(payload).map_err(|e| {
            LlmError::InvalidResponse(format!("malformed OpenAI SSE JSON frame: {e}"))
        })?;

        if let Some(usage) = val.get("usage") {
            if let Some(pt) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                self.usage.prompt_tokens = pt;
            }
            if let Some(ct) = usage.get("completion_tokens").and_then(Value::as_u64) {
                self.usage.completion_tokens = ct;
            }
        }

        if let Some(choice) = val
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        {
            if let Some(fr) = choice.get("finish_reason").filter(|fr| !fr.is_null()) {
                self.saw_done = true;
                self.finish = FinishReason::from_provider(fr.as_str());
            }
            if let Some(delta) = choice.get("delta") {
                if let Some(text) = delta.get("content").and_then(Value::as_str) {
                    self.emit_delta(text, on_chunk);
                }
                if let Some(text) = delta
                    .get("refusal")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                {
                    self.refused = true;
                    self.emit_delta(text, on_chunk);
                }
                if let Some(tc_arr) = delta.get("tool_calls").and_then(Value::as_array) {
                    for tc in tc_arr {
                        let idx = tc
                            .get("index")
                            .and_then(Value::as_u64)
                            .and_then(|n| usize::try_from(n).ok())
                            .unwrap_or(0);
                        let entry = self.tool_calls.entry(idx).or_default();
                        if let Some(id) = tc.get("id").and_then(Value::as_str)
                            && !id.is_empty()
                        {
                            entry.id = id.to_string();
                        }
                        if let Some(func) = tc.get("function") {
                            if let Some(name) = func.get("name").and_then(Value::as_str)
                                && !name.is_empty()
                            {
                                entry.name.push_str(name);
                            }
                            if let Some(args_piece) = func.get("arguments").and_then(Value::as_str)
                            {
                                entry.arguments_raw.push_str(args_piece);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn process_anthropic_payload(
        &mut self,
        payload: &str,
        on_chunk: Option<&(dyn Fn(AgentStreamChunk) + Send + Sync)>,
    ) -> Result<(), LlmError> {
        let val: Value = serde_json::from_str(payload).map_err(|e| {
            LlmError::InvalidResponse(format!("malformed Anthropic SSE JSON frame: {e}"))
        })?;
        let event_type = val
            .get("type")
            .and_then(Value::as_str)
            .or(self.last_event_type.as_deref())
            .unwrap_or("");

        match event_type {
            "message_start" => {
                if let Some(in_tok) = val
                    .get("message")
                    .and_then(|m| m.get("usage"))
                    .and_then(|u| u.get("input_tokens"))
                    .and_then(Value::as_u64)
                {
                    self.usage.prompt_tokens = in_tok;
                }
            }
            "content_block_start" => {
                let idx = val
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(0);
                if let Some(block) = val.get("content_block") {
                    match block.get("type").and_then(Value::as_str) {
                        Some("tool_use") => {
                            let entry = self.tool_calls.entry(idx).or_default();
                            if let Some(id) = block.get("id").and_then(Value::as_str) {
                                entry.id = id.to_string();
                            }
                            if let Some(name) = block.get("name").and_then(Value::as_str) {
                                entry.name = name.to_string();
                            }
                            if let Some(input) = block.get("input") {
                                entry.initial_input = Some(input.clone());
                            }
                        }
                        Some("text") => {
                            if let Some(text) = block.get("text").and_then(Value::as_str) {
                                self.emit_delta(text, on_chunk);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "content_block_delta" => {
                let idx = val
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(0);
                if let Some(delta) = val.get("delta") {
                    if let Some(text) = delta.get("text").and_then(Value::as_str) {
                        self.emit_delta(text, on_chunk);
                    } else if let Some(part) = delta.get("partial_json").and_then(Value::as_str) {
                        let entry = self.tool_calls.entry(idx).or_default();
                        entry.arguments_raw.push_str(part);
                    }
                }
            }
            "message_delta" => {
                if let Some(out_tok) = val
                    .get("usage")
                    .and_then(|u| u.get("output_tokens"))
                    .and_then(Value::as_u64)
                {
                    self.usage.completion_tokens = out_tok;
                }
                if let Some(sr) = val
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .filter(|sr| !sr.is_null())
                {
                    self.saw_done = true;
                    self.finish = FinishReason::from_provider(sr.as_str());
                }
            }
            "message_stop" => {
                self.saw_done = true;
            }
            "error" => {
                let msg = val
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("Anthropic SSE error event");
                return Err(LlmError::InvalidResponse(msg.to_string()));
            }
            _ => {}
        }

        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct StreamAttemptError {
    pub error: LlmError,
    pub emitted_any: bool,
}

/// Execute a single HTTP streaming completion against a provider profile, bounded by
/// `MAX_SSE_TOTAL_BYTES` and `MAX_SSE_CHUNKS`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_http_completion(
    client: &reqwest::Client,
    profile: &ModelProfile,
    provider_label: &str,
    api_key: Option<&str>,
    max_tokens: u32,
    effort: Option<ReasoningEffort>,
    effort_dropped: &std::sync::atomic::AtomicBool,
    messages: &[AgentMessage],
    tools: &[ToolSchema],
    on_chunk: Option<&(dyn Fn(AgentStreamChunk) + Send + Sync)>,
) -> Result<LlmTurnResponse, StreamAttemptError> {
    let first = stream_once(
        client,
        profile,
        provider_label,
        api_key,
        max_tokens,
        effort,
        messages,
        tools,
        on_chunk,
    )
    .await;
    // A model without reasoning rejects the field (HTTP 400/422): ask once more without it and
    // record that it was dropped, so the caller can say so.
    let rejected = effort.is_some()
        && matches!(&first, Err(StreamAttemptError { error: LlmError::Http(e), emitted_any: false })
            if e.status().is_some_and(|s| s == 400 || s == 422));
    if !rejected {
        return first;
    }
    effort_dropped.store(true, std::sync::atomic::Ordering::Relaxed);
    stream_once(
        client,
        profile,
        provider_label,
        api_key,
        max_tokens,
        None,
        messages,
        tools,
        on_chunk,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn stream_once(
    client: &reqwest::Client,
    profile: &ModelProfile,
    provider_label: &str,
    api_key: Option<&str>,
    max_tokens: u32,
    effort: Option<ReasoningEffort>,
    messages: &[AgentMessage],
    tools: &[ToolSchema],
    on_chunk: Option<&(dyn Fn(AgentStreamChunk) + Send + Sync)>,
) -> Result<LlmTurnResponse, StreamAttemptError> {
    let body = provider_request_body(
        profile.provider,
        &profile.model,
        max_tokens,
        effort,
        messages,
        tools,
        true,
    );

    let mut req = client
        .post(&profile.base_url)
        .header("accept", "text/event-stream, application/json")
        .json(&body);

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

    let resp = req.send().await.map_err(|e| StreamAttemptError {
        error: LlmError::Http(e),
        emitted_any: false,
    })?;
    if resp.status().is_redirection() {
        return Err(StreamAttemptError {
            error: LlmError::InvalidResponse(format!(
                "LLM provider redirect refused (HTTP {})",
                resp.status()
            )),
            emitted_any: false,
        });
    }
    let mut resp = resp;
    if let Some(overflow) = context_overflow_in(&mut resp).await {
        return Err(StreamAttemptError {
            error: overflow,
            emitted_any: false,
        });
    }
    let mut resp = resp.error_for_status().map_err(|e| StreamAttemptError {
        error: LlmError::Http(e),
        emitted_any: false,
    })?;

    let is_sse = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

    if is_sse {
        let mut parser = SseStreamParser::new(profile.provider, provider_label, &profile.model);
        loop {
            match resp.chunk().await {
                Ok(Some(bytes)) => {
                    if let Err(err) = parser.feed_bytes(&bytes, on_chunk) {
                        return Err(StreamAttemptError {
                            error: err,
                            emitted_any: parser.emitted_any(),
                        });
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    return Err(StreamAttemptError {
                        error: LlmError::Http(err),
                        emitted_any: parser.emitted_any(),
                    });
                }
            }
        }
        let emitted = parser.emitted_any();
        parser.finish(on_chunk).map_err(|err| StreamAttemptError {
            error: err,
            emitted_any: emitted,
        })
    } else {
        // Non-SSE JSON response fallback (still strictly bounded).
        let mut raw = Vec::new();
        let mut chunks = 0_usize;
        while let Some(bytes) = resp.chunk().await.map_err(|e| StreamAttemptError {
            error: LlmError::Http(e),
            emitted_any: false,
        })? {
            chunks = chunks.saturating_add(1);
            if chunks > MAX_SSE_CHUNKS
                || raw.len().saturating_add(bytes.len()) > MAX_SSE_TOTAL_BYTES
            {
                return Err(StreamAttemptError {
                    error: LlmError::InvalidResponse(
                        "LLM JSON response exceeded maximum byte/chunk limit".to_string(),
                    ),
                    emitted_any: false,
                });
            }
            raw.extend_from_slice(&bytes);
        }
        let val: Value = serde_json::from_slice(&raw).map_err(|e| StreamAttemptError {
            error: LlmError::InvalidResponse(format!("invalid LLM JSON response: {e}")),
            emitted_any: false,
        })?;
        let turn =
            parse_provider_response(&val, profile.provider).map_err(|err| StreamAttemptError {
                error: err,
                emitted_any: false,
            })?;
        if let Some(cb) = on_chunk {
            if !turn.content.is_empty() {
                cb(AgentStreamChunk {
                    delta_text: turn.content.clone(),
                    provider: provider_label.to_string(),
                    model: profile.model.clone(),
                    done: false,
                });
            }
            cb(AgentStreamChunk {
                delta_text: String::new(),
                provider: provider_label.to_string(),
                model: profile.model.clone(),
                done: true,
            });
        }
        Ok(turn)
    }
}

/// Ordered multi-provider LLM failover pool with safe-window retry, pooled HTTP client,
/// live streaming, circuit breakers, and per-turn telemetry.
#[derive(Debug, Clone)]
pub struct LlmPool {
    profiles: Vec<LlmPoolEntry>,
    breakers: BreakerRegistry,
    reasoning_effort: Option<ReasoningEffort>,
    role: ModelRole,
    refusal_failover: bool,
    /// Turns of this pool's run handed to another provider after a refusal.
    failovers: Arc<std::sync::atomic::AtomicUsize>,
    effort_dropped: Arc<std::sync::atomic::AtomicBool>,
    client: Result<reqwest::Client, String>,
    last_telemetry: Arc<Mutex<Option<PoolTurnTelemetry>>>,
}

impl LlmPool {
    #[must_use]
    pub fn new(mut profiles: Vec<LlmPoolEntry>, breakers: BreakerRegistry) -> Self {
        profiles.sort_by_key(|p| p.priority);
        let client = build_llm_http_client(Duration::from_secs(60)).map_err(|e| e.to_string());
        Self {
            profiles,
            breakers,
            reasoning_effort: None,
            role: ModelRole::Default,
            refusal_failover: false,
            failovers: Arc::default(),
            effort_dropped: Arc::default(),
            client,
            last_telemetry: Arc::new(Mutex::new(None)),
        }
    }

    /// Asks the models of this pool to think this hard, where their provider takes the setting.
    #[must_use]
    /// True once a provider rejected the reasoning-effort field and the request was repeated
    /// without it.
    pub fn effort_was_dropped(&self) -> bool {
        self.effort_dropped
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn with_reasoning_effort(mut self, effort: Option<ReasoningEffort>) -> Self {
        self.reasoning_effort = effort;
        self
    }

    /// The role this pool serves: a profile that cannot serve it (no tool calling, a window too
    /// small for the agent loop) is skipped, and a pool with none left fails the turn.
    #[must_use]
    pub fn with_role(mut self, role: ModelRole) -> Self {
        self.role = role;
        self
    }

    /// Whether a refused turn moves on to the next profile, which sends it the whole
    /// conversation. Off by default.
    #[must_use]
    pub fn with_refusal_failover(mut self, on: bool) -> Self {
        self.refusal_failover = on;
        self
    }

    fn configured_client(&self) -> Result<&reqwest::Client, LlmError> {
        self.client.as_ref().map_err(|err| {
            LlmError::InvalidResponse(format!(
                "failed to initialize configured LLM HTTP client: {err}"
            ))
        })
    }

    #[must_use]
    pub fn breakers(&self) -> &BreakerRegistry {
        &self.breakers
    }

    /// Return the exact provider/model/latency/failover telemetry recorded on the last turn.
    #[must_use]
    pub fn last_telemetry(&self) -> Option<PoolTurnTelemetry> {
        self.last_telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// ARTEX `RecordCall`: how one failed attempt moves a profile's health. Content refusals
    /// are neutral, a stream that already delivered output leaves the state alone, and a
    /// request-scoped client error clears an atomic call's failure run instead of counting.
    fn record_failed_attempt(&self, profile_id: &str, err: &LlmError, committed: bool) {
        let err_str = err.to_string();
        if committed || is_content_policy_refusal(&err_str) {
            return;
        }
        if is_request_scoped_client_error(err) {
            self.breakers.record_success(profile_id);
            return;
        }
        match classify_llm_error(err) {
            FailureClass::AuthOrQuota => {
                self.breakers
                    .record_failure(profile_id, &err_str, true, now_ms());
            }
            FailureClass::RateLimited => {
                self.breakers
                    .record_rate_limit(profile_id, &err_str, None, now_ms());
            }
            FailureClass::Transient => {
                let immediate = is_immediate_trip_error(err);
                self.breakers
                    .record_failure(profile_id, &err_str, immediate, now_ms());
            }
        }
    }

    fn record_telemetry(&self, telemetry: PoolTurnTelemetry) {
        let mut guard = self
            .last_telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(telemetry);
    }

    fn enabled_candidates(&self, now_ms: i64) -> Vec<LlmPoolEntry> {
        let mut healthy = Vec::new();
        let mut tripped = Vec::new();
        let serves_role = |p: &&LlmPoolEntry| p.profile().check_role(self.role).is_ok();
        for p in self
            .profiles
            .iter()
            .filter(|p| p.enabled)
            .filter(serves_role)
        {
            if self.breakers.is_open_at(&p.id, now_ms) {
                tripped.push(p.clone());
            } else {
                healthy.push(p.clone());
            }
        }
        // Try healthy profiles first; fall back to tripped only if all enabled profiles are tripped
        if healthy.is_empty() { tripped } else { healthy }
    }

    /// The pool's client and the profiles that may serve this turn, in order; records a failed
    /// turn when there are none.
    fn begin(&self, turn: &TurnState) -> Result<(&reqwest::Client, Vec<LlmPoolEntry>), LlmError> {
        let client = match self.configured_client() {
            Ok(client) => client,
            Err(err) => {
                self.record_telemetry(turn.telemetry("unconfigured", "unconfigured", "failed"));
                return Err(err);
            }
        };
        let candidates = self.enabled_candidates(now_ms());
        if candidates.is_empty() {
            self.record_telemetry(turn.telemetry("unconfigured", "unconfigured", "failed"));
            return Err(self.no_candidates());
        }
        Ok((client, candidates))
    }

    /// Why nothing can serve the turn: no enabled profile, or none fit the role.
    fn no_candidates(&self) -> LlmError {
        let reasons: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| p.enabled)
            .filter_map(|p| p.profile().check_role(self.role).err())
            .map(|e| e.to_string())
            .collect();
        if reasons.is_empty() {
            LlmError::InvalidResponse("no enabled LLM profiles configured in pool".to_string())
        } else {
            LlmError::Unsuitable(reasons.join("; "))
        }
    }

    /// Sorts the reply of `entry` into an answer, a refusal to hand to the next profile, or a
    /// refusal that stays the answer. A refusal is only handed on when failover is on, the run
    /// has failovers left, nothing of the reply has gone to the caller (`replayable`), and the
    /// next profile is no less local than this one. Offensive-suitable profiles go first.
    fn screen(
        &self,
        entry: &LlmPoolEntry,
        provider_name: &str,
        resp: LlmTurnResponse,
        ask: &Ask<'_>,
        turn: &mut TurnState,
        pending: &mut VecDeque<LlmPoolEntry>,
    ) -> Screened {
        if !self.refusal_failover {
            return Screened::Answer(resp);
        }
        let Some(refusal) =
            detect_refusal(&resp, !ask.tools.is_empty(), follows_denial(ask.messages))
        else {
            return Screened::Answer(resp);
        };
        let first_of_turn = turn.refusals.is_empty();
        let used = self.failovers.load(std::sync::atomic::Ordering::Relaxed);
        if first_of_turn && used >= MAX_REFUSAL_FAILOVERS_PER_RUN {
            return Screened::Answer(resp);
        }
        turn.refusals.push(RefusalRecord {
            provider: provider_name.to_string(),
            model: entry.model.clone(),
            kind: refusal.kind,
            excerpt: refusal.excerpt,
        });
        if !ask.replayable {
            return Screened::Refused(resp);
        }
        if first_of_turn {
            self.failovers
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if turn.first_failed.is_none() {
            turn.first_failed = Some(provider_name.to_string());
        }
        if entry.profile().is_local() {
            // A conversation kept on this machine is not replayed to a hosted provider.
            pending.retain(|e| e.profile().is_local());
        }
        pending
            .make_contiguous()
            .sort_by_key(|e| !e.capabilities.offensive_suitable);
        turn.refused = Some((resp, provider_name.to_string(), entry.model.clone()));
        Screened::Retry
    }

    /// The turn after every profile was tried and none answered: the last refusal is the
    /// answer when there was one, else the last error.
    fn conclude(&self, turn: TurnState) -> Result<(LlmTurnResponse, PoolTurnTelemetry), LlmError> {
        if let Some((resp, provider, model)) = turn.refused.as_ref() {
            let telemetry = turn.telemetry(provider, model, "refused");
            self.record_telemetry(telemetry.clone());
            return Ok((resp.clone(), telemetry));
        }
        self.record_telemetry(turn.telemetry(&turn.last_provider, &turn.last_model, "failed"));
        Err(turn
            .last_err
            .unwrap_or_else(|| LlmError::InvalidResponse("all LLM profiles failed".to_string())))
    }

    /// Complete a non-streaming turn with safe-window failover and exact per-turn telemetry.
    /// A refusal moves on to the next profile like an outage does, unless refusal failover is
    /// off.
    pub async fn complete_with_telemetry(
        &self,
        messages: &[AgentMessage],
        tools: &[ToolSchema],
    ) -> Result<(LlmTurnResponse, PoolTurnTelemetry), LlmError> {
        let mut turn = TurnState::new();
        let (client, candidates) = self.begin(&turn)?;
        let mut pending: VecDeque<LlmPoolEntry> = candidates.into();

        while let Some(entry) = pending.pop_front() {
            turn.attempts = turn.attempts.saturating_add(1);
            let provider_name = entry_provider_label(&entry);
            turn.last_provider.clone_from(&provider_name);
            turn.last_model.clone_from(&entry.model);

            let mut backend =
                HttpLlmBackend::with_client(entry.profile(), entry.api_key.clone(), client.clone());
            backend.reasoning_effort = self.reasoning_effort;

            match backend.complete(messages, tools).await {
                Ok(resp) => {
                    let ask = Ask {
                        messages,
                        tools,
                        replayable: true,
                    };
                    let (resp, status) = match self.screen(
                        &entry,
                        &provider_name,
                        resp,
                        &ask,
                        &mut turn,
                        &mut pending,
                    ) {
                        Screened::Answer(resp) => (resp, "ok"),
                        Screened::Refused(resp) => (resp, "refused"),
                        Screened::Retry => continue,
                    };
                    self.breakers.record_success(&entry.id);
                    let telemetry = turn.telemetry(&provider_name, &entry.model, status);
                    self.record_telemetry(telemetry.clone());
                    return Ok((resp, telemetry));
                }
                Err(err) => {
                    self.record_failed_attempt(&entry.id, &err, false);

                    if !is_retryable_failover_error(&err) {
                        self.record_telemetry(turn.telemetry(
                            &provider_name,
                            &entry.model,
                            "failed",
                        ));
                        return Err(err);
                    }

                    if turn.first_failed.is_none() {
                        turn.first_failed = Some(provider_name);
                    }
                    turn.last_err = Some(err);
                }
            }
        }
        self.conclude(turn)
    }

    /// Complete a streaming turn with live SSE token deltas, safe-window failover
    /// (never failing over after the first token chunk is emitted), and exact telemetry.
    /// A refusal is only known once the reply is in, so its text has already gone to
    /// `on_chunk`; the chunks of the next profile follow under its own name.
    pub async fn complete_streaming(
        &self,
        messages: &[AgentMessage],
        tools: &[ToolSchema],
        on_chunk: Option<StreamCallback>,
    ) -> Result<(LlmTurnResponse, PoolTurnTelemetry), LlmError> {
        let mut turn = TurnState::new();
        let (client, candidates) = self.begin(&turn)?;
        let mut pending: VecDeque<LlmPoolEntry> = candidates.into();

        while let Some(entry) = pending.pop_front() {
            turn.attempts = turn.attempts.saturating_add(1);
            let provider_name = entry_provider_label(&entry);
            turn.last_provider.clone_from(&provider_name);
            turn.last_model.clone_from(&entry.model);

            let profile = entry.profile();

            match stream_http_completion(
                client,
                &profile,
                &provider_name,
                entry.api_key.as_deref(),
                profile.limits().max_output_tokens,
                self.reasoning_effort,
                &self.effort_dropped,
                messages,
                tools,
                on_chunk.as_deref(),
            )
            .await
            {
                Ok(resp) => {
                    let ask = Ask {
                        messages,
                        tools,
                        replayable: !(on_chunk.is_some() && !resp.content.is_empty()),
                    };
                    let (resp, status) = match self.screen(
                        &entry,
                        &provider_name,
                        resp,
                        &ask,
                        &mut turn,
                        &mut pending,
                    ) {
                        Screened::Answer(resp) => (resp, "ok"),
                        Screened::Refused(resp) => (resp, "refused"),
                        Screened::Retry => continue,
                    };
                    self.breakers.record_success(&entry.id);
                    let telemetry = turn.telemetry(&provider_name, &entry.model, status);
                    self.record_telemetry(telemetry.clone());
                    return Ok((resp, telemetry));
                }
                Err(StreamAttemptError { error, emitted_any }) => {
                    self.record_failed_attempt(&entry.id, &error, emitted_any);

                    if emitted_any {
                        // Safe window closed: at least one token chunk was already emitted.
                        // Never silently replay on another provider.
                        self.record_telemetry(turn.telemetry(
                            &provider_name,
                            &entry.model,
                            "aborted_mid_stream",
                        ));
                        return Err(error);
                    }

                    if !is_retryable_failover_error(&error) {
                        self.record_telemetry(turn.telemetry(
                            &provider_name,
                            &entry.model,
                            "failed",
                        ));
                        return Err(error);
                    }

                    if turn.first_failed.is_none() {
                        turn.first_failed = Some(provider_name);
                    }
                    turn.last_err = Some(error);
                }
            }
        }
        self.conclude(turn)
    }
}

/// What a reply is judged against.
struct Ask<'a> {
    messages: &'a [AgentMessage],
    tools: &'a [ToolSchema],
    /// Nothing of the reply has reached the caller, so another profile may answer instead.
    replayable: bool,
}

enum Screened {
    Answer(LlmTurnResponse),
    /// A refusal that is the answer: it was streamed already, so no other model replaces it.
    Refused(LlmTurnResponse),
    Retry,
}

/// The most turns of one run that a refusal may hand to another provider. A model that
/// declines again and again is not asked to be overridden again and again.
pub const MAX_REFUSAL_FAILOVERS_PER_RUN: usize = 2;

/// What one pool turn has gone through so far.
struct TurnState {
    started: Instant,
    attempts: usize,
    first_failed: Option<String>,
    last_provider: String,
    last_model: String,
    last_err: Option<LlmError>,
    refusals: Vec<RefusalRecord>,
    /// The latest refused reply with the provider and model that wrote it.
    refused: Option<(LlmTurnResponse, String, String)>,
}

impl TurnState {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            attempts: 0,
            first_failed: None,
            last_provider: String::new(),
            last_model: String::new(),
            last_err: None,
            refusals: Vec::new(),
            refused: None,
        }
    }

    fn telemetry(&self, provider: &str, model: &str, status: &str) -> PoolTurnTelemetry {
        PoolTurnTelemetry {
            provider: provider.to_string(),
            model: model.to_string(),
            latency_ms: elapsed_ms(self.started),
            failover_from: self.first_failed.clone(),
            attempt_count: self.attempts,
            status: status.to_string(),
            refusals: self.refusals.clone(),
        }
    }
}

impl LlmBackend for LlmPool {
    fn provider_label(&self) -> String {
        if let Some(tel) = self.last_telemetry() {
            return tel.provider;
        }
        self.profiles
            .iter()
            .find(|p| p.enabled)
            .map_or_else(|| "unconfigured".to_string(), entry_provider_label)
    }

    fn model_label(&self) -> String {
        if let Some(tel) = self.last_telemetry() {
            return tel.model;
        }
        self.profiles
            .iter()
            .find(|p| p.enabled)
            .map_or_else(|| "unconfigured".to_string(), |p| p.model.clone())
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let (resp, _telemetry) = self.complete_with_telemetry(messages, tools).await?;
            Ok(resp)
        })
    }

    fn complete_stream<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
        on_chunk: Option<StreamCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let (resp, _telemetry) = self.complete_streaming(messages, tools, on_chunk).await?;
            Ok(resp)
        })
    }

    fn last_turn_telemetry(&self) -> Option<PoolTurnTelemetry> {
        self.last_telemetry()
    }

    /// The smallest window among the enabled profiles that serve the pool's role: any of them
    /// may serve the next turn.
    fn limits(&self) -> ModelLimits {
        let smallest = |serving_only: bool| {
            self.profiles
                .iter()
                .filter(|p| {
                    p.enabled && (!serving_only || p.profile().check_role(self.role).is_ok())
                })
                .map(LlmPoolEntry::limits)
                .min_by_key(|l| l.context_tokens)
        };
        smallest(true)
            .or_else(|| smallest(false))
            .unwrap_or(ModelLimits::DEFAULT)
    }

    /// Serves `role` when any enabled profile can; the others are skipped per turn.
    fn check_role(&self, role: ModelRole) -> Result<(), String> {
        let mut reasons = Vec::new();
        for p in self.profiles.iter().filter(|p| p.enabled) {
            match p.profile().check_role(role) {
                Ok(()) => return Ok(()),
                Err(e) => reasons.push(e.to_string()),
            }
        }
        if reasons.is_empty() {
            reasons.push("no enabled LLM profiles configured in pool".to_string());
        }
        Err(reasons.join("; "))
    }
}

fn entry_provider_label(entry: &LlmPoolEntry) -> String {
    let trimmed = entry.id.trim();
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else {
        format!("{:?}", entry.provider).to_ascii_lowercase()
    }
}

fn is_immediate_trip_error(err: &LlmError) -> bool {
    if let LlmError::Http(http_err) = err
        && let Some(status) = http_err.status()
    {
        return matches!(status.as_u16(), 401..=403);
    }
    let err_str = err.to_string();
    err_str.contains("401")
        || err_str.contains("402")
        || err_str.contains("403")
        || err_str.to_ascii_lowercase().contains("unauthorized")
}

/// Content/safety refusals (ARTEX `isContentPolicyRefusal`): the model's policy, not an outage,
/// so they route to the next profile without moving this profile's health.
fn is_content_policy_refusal(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    [
        "cyber_policy",
        "content_policy_violation",
        "invalid_prompt",
        "content_filter",
    ]
    .iter()
    .any(|code| lower.contains(code))
}

/// A deterministic client error caused by this request (bad payload, unknown model route), not
/// by the profile's health (ARTEX: non-failover failures clear the state on atomic calls).
fn is_request_scoped_client_error(err: &LlmError) -> bool {
    match err {
        LlmError::Http(e) => e
            .status()
            .is_some_and(|s| matches!(s.as_u16(), 400 | 404 | 413 | 422)),
        LlmError::ContextOverflow(_) => true,
        LlmError::InvalidBaseUrl(_) | LlmError::InvalidResponse(_) | LlmError::Unsuitable(_) => {
            false
        }
    }
}

fn is_retryable_failover_error(err: &LlmError) -> bool {
    match err {
        LlmError::Http(http_err) => match http_err.status() {
            Some(status) => {
                matches!(status.as_u16(), 401..=403 | 408 | 429) || status.is_server_error()
            }
            // Transport / DNS / connection reset / timeout error before first token.
            None => true,
        },
        // The same request overflows on every profile of the pool; the loop shrinks it.
        LlmError::InvalidBaseUrl(_)
        | LlmError::InvalidResponse(_)
        | LlmError::ContextOverflow(_)
        | LlmError::Unsuitable(_) => false,
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn half_open_probe_starts_fresh_and_content_refusals_are_recognised() {
        let reg = BreakerRegistry::new();
        for t in 0..3 {
            reg.record_failure("p1", "timeout", false, 1_000 + t);
        }
        assert!(reg.is_open_at("p1", 2_000));
        // After the 1m cooldown, one more transient blip must not re-open the breaker.
        reg.record_failure("p1", "timeout", false, 62_000);
        assert!(!reg.is_open_at("p1", 62_001));

        assert!(is_content_policy_refusal(
            "HTTP 400: {\"error\":{\"code\":\"content_policy_violation\"}}"
        ));
        assert!(!is_content_policy_refusal("HTTP 503 Service Unavailable"));
    }

    #[test]
    fn circuit_breaker_applies_cooldown_ladder_and_resets() {
        let reg = BreakerRegistry::new();
        assert!(!reg.is_open_at("p1", 1_000));

        // 2 transient failures do not trip yet
        reg.record_failure("p1", "timeout", false, 1_000);
        reg.record_failure("p1", "timeout", false, 2_000);
        assert!(!reg.is_open_at("p1", 2_500));

        // 3rd transient failure trips for 60s
        reg.record_failure("p1", "502 bad gateway", false, 3_000);
        assert!(reg.is_open_at("p1", 30_000));
        assert!(!reg.is_open_at("p1", 70_000));

        // Auth error trips immediately
        reg.record_failure("p2", "401 unauthorized", true, 5_000);
        assert!(reg.is_open_at("p2", 10_000));
        reg.reset("p2");
        assert!(!reg.is_open_at("p2", 10_000));
    }

    #[test]
    fn sse_parser_handles_openai_and_anthropic_and_enforces_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut openai = SseStreamParser::new(LlmProviderKind::OpenAiCompatible, "oa", "gpt-4");
        let collected = Arc::new(Mutex::new(Vec::<AgentStreamChunk>::new()));
        let col_clone = Arc::clone(&collected);
        let cb = move |chunk: AgentStreamChunk| {
            if let Ok(mut guard) = col_clone.lock() {
                guard.push(chunk);
            }
        };
        openai.feed_bytes(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n",
            Some(&cb),
        )?;
        openai.feed_bytes(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"lo!\"}}]}\n\ndata: [DONE]\n\n",
            Some(&cb),
        )?;
        let resp = openai.finish(Some(&cb))?;
        assert_eq!(resp.content, "Hello!");
        let chunks = collected.lock().map_err(|_| "lock poisoned")?.clone();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].delta_text, "Hel");
        assert!(!chunks[0].done);
        assert_eq!(chunks[1].delta_text, "lo!");
        assert!(!chunks[1].done);
        assert!(chunks[2].done);

        // Anthropic format
        let mut anthropic = SseStreamParser::new(LlmProviderKind::Anthropic, "ant", "claude-3");
        anthropic.feed_bytes(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"Hi \"}}\n\n",
            None,
        )?;
        anthropic.feed_bytes(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"there\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            None,
        )?;
        let a_resp = anthropic.finish(None)?;
        assert_eq!(a_resp.content, "Hi there");

        // Bounds enforcement
        let mut tiny = SseStreamParser::with_limits(
            LlmProviderKind::OpenAiCompatible,
            "oa",
            "gpt-4",
            16,
            2,
            64,
        );
        assert!(tiny.feed_bytes(b"01234567890123456789", None).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn llm_pool_fails_over_from_401_primary_to_healthy_secondary()
    -> Result<(), Box<dyn std::error::Error>> {
        let primary = TcpListener::bind("127.0.0.1:0").await?;
        let primary_addr = primary.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = primary.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\ninvalid key!",
                    )
                    .await;
            }
        });

        let backup = TcpListener::bind("127.0.0.1:0").await?;
        let backup_addr = backup.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = backup.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = json!({
                    "choices": [{ "message": { "role": "assistant", "content": "Backup model answered!" } }],
                    "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let breakers = BreakerRegistry::new();
        let pool = LlmPool::new(
            vec![
                LlmPoolEntry {
                    id: "primary".to_string(),
                    name: "Primary".to_string(),
                    provider: LlmProviderKind::OpenAiCompatible,
                    base_url: format!("http://{primary_addr}/v1/chat/completions"),
                    model: "gpt-primary".to_string(),
                    api_key: Some("bad-key".to_string()),
                    enabled: true,
                    priority: 1,
                    limits_override: None,
                    capabilities: crate::llm::ModelCapabilities::default(),
                },
                LlmPoolEntry {
                    id: "backup".to_string(),
                    name: "Backup".to_string(),
                    provider: LlmProviderKind::OpenAiCompatible,
                    base_url: format!("http://{backup_addr}/v1/chat/completions"),
                    model: "gpt-backup".to_string(),
                    api_key: Some("ok-key".to_string()),
                    enabled: true,
                    priority: 2,
                    limits_override: None,
                    capabilities: crate::llm::ModelCapabilities::default(),
                },
            ],
            breakers.clone(),
        );

        let messages = vec![AgentMessage::User {
            content: "Hello".to_string(),
        }];
        let res = pool.complete(&messages, &[]).await?;
        assert_eq!(res.content, "Backup model answered!");
        assert!(breakers.is_open_at("primary", now_ms()));
        assert!(!breakers.is_open_at("backup", now_ms()));
        assert_eq!(pool.provider_label(), "backup");
        assert_ne!(pool.provider_label(), "llm_pool");
        let tel = pool.last_telemetry();
        assert!(tel.is_some());
        if let Some(t) = tel {
            assert_eq!(t.provider, "backup");
            assert_eq!(t.model, "gpt-backup");
            assert_eq!(t.failover_from.as_deref(), Some("primary"));
            assert_eq!(t.attempt_count, 2);
            assert_eq!(t.status, "ok");
        }
        Ok(())
    }

    #[test]
    fn llm_pool_entry_debug_redacts_api_key_and_rate_limit_backoff_works() {
        let entry = LlmPoolEntry {
            id: "p1".to_string(),
            name: "Primary".to_string(),
            provider: LlmProviderKind::Anthropic,
            base_url: "https://api.anthropic.com/v1/messages".to_string(),
            model: "claude-sonnet".to_string(),
            api_key: Some("sk-ant-secret-9999".to_string()),
            enabled: true,
            priority: 1,
            limits_override: None,
            capabilities: crate::llm::ModelCapabilities::default(),
        };
        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("sk-ant-secret-9999"));
        assert!(dbg.contains("<redacted>"));

        let reg = BreakerRegistry::new();
        reg.record_rate_limit("p1", "429 Too Many Requests", None, 10_000);
        assert!(reg.is_open_at("p1", 20_000));
        // 15s initial rate-limit backoff expires by 26s (distinct from 60s auth cooldown)
        assert!(!reg.is_open_at("p1", 26_000));
    }

    #[tokio::test]
    async fn llm_pool_backs_off_and_fails_over_on_http_429()
    -> Result<(), Box<dyn std::error::Error>> {
        let rate_limited = TcpListener::bind("127.0.0.1:0").await?;
        let rl_addr = rate_limited.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = rate_limited.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 10\r\nConnection: close\r\n\r\nrate limit",
                    )
                    .await;
            }
        });

        let backup = TcpListener::bind("127.0.0.1:0").await?;
        let backup_addr = backup.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = backup.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = json!({
                    "choices": [{ "message": { "role": "assistant", "content": "Secondary handled 429!" } }],
                    "usage": { "prompt_tokens": 8, "completion_tokens": 4 }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let breakers = BreakerRegistry::new();
        let pool = LlmPool::new(
            vec![
                LlmPoolEntry {
                    id: "rl-primary".to_string(),
                    name: "Rate Limited Primary".to_string(),
                    provider: LlmProviderKind::OpenAiCompatible,
                    base_url: format!("http://{rl_addr}/v1/chat/completions"),
                    model: "gpt-primary".to_string(),
                    api_key: Some("k1".to_string()),
                    enabled: true,
                    priority: 1,
                    limits_override: None,
                    capabilities: crate::llm::ModelCapabilities::default(),
                },
                LlmPoolEntry {
                    id: "healthy-backup".to_string(),
                    name: "Healthy Backup".to_string(),
                    provider: LlmProviderKind::OpenAiCompatible,
                    base_url: format!("http://{backup_addr}/v1/chat/completions"),
                    model: "gpt-backup".to_string(),
                    api_key: Some("k2".to_string()),
                    enabled: true,
                    priority: 2,
                    limits_override: None,
                    capabilities: crate::llm::ModelCapabilities::default(),
                },
            ],
            breakers.clone(),
        );

        let res = pool
            .complete(
                &[AgentMessage::User {
                    content: "Ping".to_string(),
                }],
                &[],
            )
            .await?;
        assert_eq!(res.content, "Secondary handled 429!");
        let snap = breakers.snapshot(&["rl-primary".to_string()], now_ms());
        assert!(snap[0].is_open);
        assert_eq!(snap[0].trip_count, 1);
        Ok(())
    }

    #[tokio::test]
    async fn llm_pool_streaming_refuses_redirects_without_leaking_credentials()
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
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let pool = LlmPool::new(
            vec![LlmPoolEntry {
                id: "redir-primary".to_string(),
                name: "Redirect Primary".to_string(),
                provider: LlmProviderKind::OpenAiCompatible,
                base_url: format!("http://{redirect_addr}/v1/chat/completions"),
                model: "gpt-primary".to_string(),
                api_key: Some("sk-pool-secret".to_string()),
                enabled: true,
                priority: 1,
                limits_override: None,
                capabilities: crate::llm::ModelCapabilities::default(),
            }],
            BreakerRegistry::new(),
        );

        let err = pool
            .complete_streaming(
                &[AgentMessage::User {
                    content: "Stream ping".to_string(),
                }],
                &[],
                None,
            )
            .await;
        redirect_srv.await?;
        target_srv.abort();

        assert!(
            matches!(err, Err(LlmError::InvalidResponse(ref msg)) if msg.contains("redirect")),
            "expected streaming redirect refusal, got {err:?}"
        );
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        Ok(())
    }
}

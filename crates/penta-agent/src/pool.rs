//! Multi-provider LLM failover pool with persisted circuit-breaker health state
//! inspired by ARTEX (`llmpool/pool.go`, `llmpool/health.go`).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::WorkspaceStore;
use serde::{Deserialize, Serialize};

use crate::autonomous::{AgentMessage, HttpLlmBackend, LlmBackend, LlmTurnResponse, ToolSchema};
use crate::llm::{LlmError, LlmProviderKind, ModelProfile};

const COOLDOWN_LADDER_MS: &[i64] = &[60_000, 300_000, 1_800_000];
const RATE_LIMIT_BACKOFF_MS: &[i64] = &[15_000, 30_000, 60_000];
const SOFT_TRIP_THRESHOLD: u32 = 3;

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

/// Ordered multi-provider LLM failover pool with safe-window retry, pooled HTTP client,
/// and circuit breakers.
#[derive(Debug, Clone)]
pub struct LlmPool {
    profiles: Vec<LlmPoolEntry>,
    breakers: BreakerRegistry,
    client: reqwest::Client,
}

impl LlmPool {
    #[must_use]
    pub fn new(mut profiles: Vec<LlmPoolEntry>, breakers: BreakerRegistry) -> Self {
        profiles.sort_by_key(|p| p.priority);
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            profiles,
            breakers,
            client,
        }
    }

    #[must_use]
    pub fn breakers(&self) -> &BreakerRegistry {
        &self.breakers
    }

    fn enabled_candidates(&self, now_ms: i64) -> Vec<LlmPoolEntry> {
        let mut healthy = Vec::new();
        let mut tripped = Vec::new();
        for p in self.profiles.iter().filter(|p| p.enabled) {
            if self.breakers.is_open_at(&p.id, now_ms) {
                tripped.push(p.clone());
            } else {
                healthy.push(p.clone());
            }
        }
        // Try healthy profiles first; fall back to tripped only if all enabled profiles are tripped
        if healthy.is_empty() { tripped } else { healthy }
    }
}

impl LlmBackend for LlmPool {
    fn provider_label(&self) -> String {
        "llm_pool".to_string()
    }

    fn model_label(&self) -> String {
        self.profiles
            .iter()
            .find(|p| p.enabled)
            .map_or_else(|| "pool".to_string(), |p| p.model.clone())
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let now = now_ms();
            let candidates = self.enabled_candidates(now);
            if candidates.is_empty() {
                return Err(LlmError::InvalidResponse(
                    "no enabled LLM profiles configured in pool".to_string(),
                ));
            }

            let mut last_err: Option<LlmError> = None;
            for entry in candidates {
                let backend = HttpLlmBackend::with_client(
                    ModelProfile {
                        id: entry.id.clone(),
                        provider: entry.provider,
                        base_url: entry.base_url.clone(),
                        model: entry.model.clone(),
                    },
                    entry.api_key.clone(),
                    self.client.clone(),
                );

                match backend.complete(messages, tools).await {
                    Ok(resp) => {
                        self.breakers.record_success(&entry.id);
                        return Ok(resp);
                    }
                    Err(err) => {
                        let err_str = err.to_string();
                        match classify_llm_error(&err) {
                            FailureClass::AuthOrQuota => {
                                self.breakers
                                    .record_failure(&entry.id, &err_str, true, now_ms());
                            }
                            FailureClass::RateLimited => {
                                self.breakers.record_rate_limit(
                                    &entry.id,
                                    &err_str,
                                    None,
                                    now_ms(),
                                );
                            }
                            FailureClass::Transient => {
                                self.breakers
                                    .record_failure(&entry.id, &err_str, false, now_ms());
                            }
                        }
                        last_err = Some(err);
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| {
                LlmError::InvalidResponse("all LLM profiles failed".to_string())
            }))
        })
    }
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
}

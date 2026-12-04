//! Per-host token-bucket egress pacer to prevent accidental DoS or WAF lockout during scans.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PaceConfig {
    pub requests_per_second: f64,
    pub burst: f64,
}

impl Default for PaceConfig {
    fn default() -> Self {
        Self {
            requests_per_second: 10.0,
            burst: 20.0,
        }
    }
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe per-host token-bucket rate limiter.
#[derive(Debug, Clone)]
pub struct EgressPacer {
    config: PaceConfig,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl EgressPacer {
    #[must_use]
    pub fn new(config: PaceConfig) -> Self {
        Self {
            config: PaceConfig {
                requests_per_second: config.requests_per_second.max(0.1),
                burst: config.burst.max(1.0),
            },
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Non-blocking attempt to consume one request token for `host`.
    #[must_use]
    pub fn try_acquire(&self, host: &str) -> bool {
        self.check_or_wait_duration(host).is_none()
    }

    /// Asynchronously wait until one request token is available for `host`.
    pub async fn acquire(&self, host: &str) {
        loop {
            match self.check_or_wait_duration(host) {
                None => return,
                Some(wait) => tokio::time::sleep(wait).await,
            }
        }
    }

    fn check_or_wait_duration(&self, host: &str) -> Option<Duration> {
        let key = host.trim().to_ascii_lowercase();
        let now = Instant::now();
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = map.entry(key).or_insert_with(|| Bucket {
            tokens: self.config.burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens =
            (bucket.tokens + elapsed * self.config.requests_per_second).min(self.config.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            None
        } else {
            let deficit = 1.0 - bucket.tokens;
            let secs = (deficit / self.config.requests_per_second).max(0.005);
            Some(Duration::from_secs_f64(secs))
        }
    }
}

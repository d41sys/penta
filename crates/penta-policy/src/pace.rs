//! Per-host token-bucket egress pacer & ARTEX-inspired Noise Governor profiles
//! (`off | quiet | balanced | aggressive`) with 429/503 backoff and per-host stats.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoiseProfile {
    Off,
    Quiet,
    #[default]
    Balanced,
    Aggressive,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoiseProfileSpec {
    pub profile: NoiseProfile,
    pub requests_per_second: f64,
    pub burst: f64,
    pub max_concurrency: u32,
    pub jitter_ms: u64,
    pub backoff_on_429_ms: u64,
    pub prompt_guidance: String,
}

impl NoiseProfile {
    #[must_use]
    pub fn spec(self) -> NoiseProfileSpec {
        match self {
            Self::Off => NoiseProfileSpec {
                profile: self,
                requests_per_second: 100.0,
                burst: 100.0,
                max_concurrency: 32,
                jitter_ms: 0,
                backoff_on_429_ms: 0,
                prompt_guidance: "Noise governor disabled; still respect workspace scope.".to_string(),
            },
            Self::Quiet => NoiseProfileSpec {
                profile: self,
                requests_per_second: 1.5,
                burst: 3.0,
                max_concurrency: 2,
                jitter_ms: 350,
                backoff_on_429_ms: 4000,
                prompt_guidance: "Quiet noise profile: keep scans low-and-slow (<=2 concurrent requests, prefer targeted single requests over broad brute-force wordlists).".to_string(),
            },
            Self::Balanced => NoiseProfileSpec {
                profile: self,
                requests_per_second: 10.0,
                burst: 20.0,
                max_concurrency: 6,
                jitter_ms: 75,
                backoff_on_429_ms: 1500,
                prompt_guidance: "Balanced noise profile: cap concurrency around 6 and back off cleanly on HTTP 429/503 responses.".to_string(),
            },
            Self::Aggressive => NoiseProfileSpec {
                profile: self,
                requests_per_second: 35.0,
                burst: 50.0,
                max_concurrency: 16,
                jitter_ms: 15,
                backoff_on_429_ms: 500,
                prompt_guidance: "Aggressive noise profile (lab/authorized stress): up to 35 req/s per host with rapid 429 recovery.".to_string(),
            },
        }
    }

    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Self::Off,
            "quiet" => Self::Quiet,
            "aggressive" => Self::Aggressive,
            _ => Self::Balanced,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Quiet => "quiet",
            Self::Balanced => "balanced",
            Self::Aggressive => "aggressive",
        }
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPaceStats {
    pub host: String,
    pub requests_total: u64,
    pub throttle_events: u64,
    pub backoff_active: bool,
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
    requests_total: u64,
    throttle_events: u64,
    backoff_until: Option<Instant>,
}

/// Thread-safe per-host token-bucket rate limiter with Noise Profile backoff tracking.
#[derive(Debug, Clone)]
pub struct EgressPacer {
    profile: NoiseProfile,
    config: PaceConfig,
    backoff_on_429: Duration,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl EgressPacer {
    #[must_use]
    pub fn new(config: PaceConfig) -> Self {
        Self {
            profile: NoiseProfile::Balanced,
            config: PaceConfig {
                requests_per_second: config.requests_per_second.max(0.1),
                burst: config.burst.max(1.0),
            },
            backoff_on_429: Duration::from_millis(1500),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn from_profile(profile: NoiseProfile) -> Self {
        let spec = profile.spec();
        Self {
            profile,
            config: PaceConfig {
                requests_per_second: spec.requests_per_second.max(0.1),
                burst: spec.burst.max(1.0),
            },
            backoff_on_429: Duration::from_millis(spec.backoff_on_429_ms),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn profile(&self) -> NoiseProfile {
        self.profile
    }

    /// Record an HTTP response status for `host`, triggering backoff on 429/503.
    pub fn record_status(&self, host: &str, status_code: u16) {
        if !matches!(status_code, 429 | 503) || self.backoff_on_429.is_zero() {
            return;
        }
        let key = host.trim().to_ascii_lowercase();
        let now = Instant::now();
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = map.entry(key).or_insert_with(|| Bucket {
            tokens: self.config.burst,
            last_refill: now,
            requests_total: 0,
            throttle_events: 0,
            backoff_until: None,
        });
        bucket.throttle_events = bucket.throttle_events.saturating_add(1);
        bucket.backoff_until = Some(now + self.backoff_on_429);
    }

    /// Snapshot per-host traffic & throttle counters for UI observability.
    #[must_use]
    pub fn host_stats(&self) -> Vec<HostPaceStats> {
        let now = Instant::now();
        let map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<HostPaceStats> = map
            .iter()
            .map(|(host, b)| HostPaceStats {
                host: host.clone(),
                requests_total: b.requests_total,
                throttle_events: b.throttle_events,
                backoff_active: b.backoff_until.is_some_and(|until| until > now),
            })
            .collect();
        out.sort_by(|a, b| a.host.cmp(&b.host));
        out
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
            requests_total: 0,
            throttle_events: 0,
            backoff_until: None,
        });

        if let Some(until) = bucket.backoff_until {
            if until > now {
                return Some(until.saturating_duration_since(now));
            }
            bucket.backoff_until = None;
        }

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens =
            (bucket.tokens + elapsed * self.config.requests_per_second).min(self.config.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            bucket.requests_total = bucket.requests_total.saturating_add(1);
            None
        } else {
            let deficit = 1.0 - bucket.tokens;
            let secs = (deficit / self.config.requests_per_second).max(0.005);
            Some(Duration::from_secs_f64(secs))
        }
    }
}

//! Per-host token-bucket egress pacer & ARTEX-inspired Noise Governor profiles
//! (`off | quiet | balanced | aggressive`) with 429/503 backoff and per-host stats.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const MIN_RPS: f64 = 0.1;
const MAX_RPS: f64 = 1_000.0;
const DEFAULT_RPS: f64 = 10.0;

const MIN_BURST: f64 = 1.0;
const MAX_BURST: f64 = 1_000.0;
const DEFAULT_BURST: f64 = 20.0;

/// Maximum number of distinct host buckets retained in memory at once.
pub const MAX_HOST_BUCKETS: usize = 4_096;

/// Idle buckets older than this duration are eligible for eviction when pruning.
const IDLE_BUCKET_TTL: Duration = Duration::from_secs(300);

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
            requests_per_second: DEFAULT_RPS,
            burst: DEFAULT_BURST,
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
    max_buckets: usize,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl EgressPacer {
    #[must_use]
    pub fn new(config: PaceConfig) -> Self {
        Self {
            profile: NoiseProfile::Balanced,
            config: sanitize_pace_config(config),
            backoff_on_429: Duration::from_millis(1500),
            max_buckets: MAX_HOST_BUCKETS,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn from_profile(profile: NoiseProfile) -> Self {
        let spec = profile.spec();
        Self {
            profile,
            config: sanitize_pace_config(PaceConfig {
                requests_per_second: spec.requests_per_second,
                burst: spec.burst,
            }),
            backoff_on_429: Duration::from_millis(spec.backoff_on_429_ms),
            max_buckets: MAX_HOST_BUCKETS,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn profile(&self) -> NoiseProfile {
        self.profile
    }

    /// Record an HTTP response status for `host`, triggering backoff on 429/503.
    pub fn record_status(&self, host: &str, status_code: u16) {
        if self.profile == NoiseProfile::Off
            || !matches!(status_code, 429 | 503)
            || self.backoff_on_429.is_zero()
        {
            return;
        }
        let key = normalize_host_key(host);
        let now = Instant::now();
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(&key) {
            prune_buckets(&mut map, now, self.max_buckets);
        }
        let bucket = map.entry(key).or_insert_with(|| Bucket {
            tokens: self.config.burst,
            last_refill: now,
            requests_total: 0,
            throttle_events: 0,
            backoff_until: None,
        });
        bucket.throttle_events = bucket.throttle_events.saturating_add(1);
        bucket.last_refill = now;
        bucket.tokens = bucket.tokens.min(1.0);
        bucket.backoff_until = now.checked_add(self.backoff_on_429);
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
        let key = normalize_host_key(host);
        let now = Instant::now();
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(&key) {
            prune_buckets(&mut map, now, self.max_buckets);
        }
        let bucket = map.entry(key).or_insert_with(|| Bucket {
            tokens: self.config.burst,
            last_refill: now,
            requests_total: 0,
            throttle_events: 0,
            backoff_until: None,
        });

        if self.profile == NoiseProfile::Off {
            bucket.last_refill = now;
            bucket.requests_total = bucket.requests_total.saturating_add(1);
            return None;
        }

        if let Some(until) = bucket.backoff_until {
            if until > now {
                return Some(until.saturating_duration_since(now));
            }
            bucket.backoff_until = None;
            bucket.last_refill = now;
            bucket.tokens = bucket.tokens.min(1.0);
        }

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        let refilled = bucket.tokens + elapsed * self.config.requests_per_second;
        bucket.tokens = if refilled.is_finite() {
            refilled.clamp(0.0, self.config.burst)
        } else {
            self.config.burst
        };
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            bucket.requests_total = bucket.requests_total.saturating_add(1);
            None
        } else {
            let deficit = (1.0 - bucket.tokens).max(0.0);
            let secs = (deficit / self.config.requests_per_second).clamp(0.005, 60.0);
            Some(Duration::from_secs_f64(secs))
        }
    }
}

fn sanitize_pace_config(config: PaceConfig) -> PaceConfig {
    let requests_per_second = if config.requests_per_second.is_finite() {
        config.requests_per_second.clamp(MIN_RPS, MAX_RPS)
    } else {
        DEFAULT_RPS
    };
    let burst = if config.burst.is_finite() {
        config.burst.clamp(MIN_BURST, MAX_BURST)
    } else {
        DEFAULT_BURST
    };
    PaceConfig {
        requests_per_second,
        burst,
    }
}

fn normalize_host_key(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn prune_buckets(map: &mut HashMap<String, Bucket>, now: Instant, max_buckets: usize) {
    let limit = max_buckets.max(1);
    if map.len() < limit {
        return;
    }
    map.retain(|_, b| {
        b.backoff_until.is_some_and(|u| u > now)
            || now.saturating_duration_since(b.last_refill) < IDLE_BUCKET_TTL
    });
    while map.len() >= limit {
        let oldest = map
            .iter()
            .min_by_key(|(_, b)| b.last_refill)
            .map(|(k, _)| k.clone());
        let Some(key) = oldest else {
            break;
        };
        map.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_non_finite_and_out_of_range_floats() {
        for bad in [
            PaceConfig {
                requests_per_second: f64::NAN,
                burst: f64::NAN,
            },
            PaceConfig {
                requests_per_second: f64::INFINITY,
                burst: f64::INFINITY,
            },
            PaceConfig {
                requests_per_second: f64::NEG_INFINITY,
                burst: -10.0,
            },
        ] {
            let pacer = EgressPacer::new(bad);
            assert!(pacer.config.requests_per_second.is_finite());
            assert!(pacer.config.burst.is_finite());
            assert!(pacer.config.requests_per_second >= MIN_RPS);
            assert!(pacer.config.requests_per_second <= MAX_RPS);
            assert!(pacer.config.burst >= MIN_BURST);
            assert!(pacer.config.burst <= MAX_BURST);
            assert!(pacer.try_acquire("lab.local"));
        }

        // Massive finite values are clamped to safe upper bounds
        let huge = EgressPacer::new(PaceConfig {
            requests_per_second: 1e12,
            burst: 1e12,
        });
        assert_eq!(huge.config.requests_per_second, MAX_RPS);
        assert_eq!(huge.config.burst, MAX_BURST);
    }

    #[test]
    fn strips_trailing_dot_on_host_keys_so_fqdn_cannot_double_budget() {
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 0.1,
            burst: 1.0,
        });
        assert!(pacer.try_acquire("api.lab.local"));
        assert!(
            !pacer.try_acquire("API.LAB.LOCAL."),
            "trailing dot variant must share the same bucket"
        );
        assert_eq!(pacer.host_stats().len(), 1);
    }

    #[test]
    fn backoff_exit_advances_last_refill_without_burst_spike() {
        let mut pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 100.0,
            burst: 20.0,
        });
        pacer.backoff_on_429 = Duration::from_millis(25);

        assert!(pacer.try_acquire("api.lab.local"));
        pacer.record_status("api.lab.local", 429);
        assert!(!pacer.try_acquire("api.lab.local"));

        std::thread::sleep(Duration::from_millis(35));
        // Only a single post-backoff probe is allowed immediately; burst must NOT spike to 20
        assert!(pacer.try_acquire("api.lab.local"));
        assert!(!pacer.try_acquire("api.lab.local"));
    }

    #[test]
    fn honors_noise_profile_off_without_throttling() {
        let pacer = EgressPacer::from_profile(NoiseProfile::Off);
        for _ in 0..500 {
            assert!(pacer.try_acquire("lab.local"));
        }
        pacer.record_status("lab.local", 429);
        assert!(pacer.try_acquire("lab.local"));
        let stats = pacer.host_stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].requests_total, 501);
        assert_eq!(stats[0].throttle_events, 0);
    }

    #[test]
    fn bounds_and_prunes_bucket_map_at_capacity() {
        let mut pacer = EgressPacer::new(PaceConfig::default());
        pacer.max_buckets = 4;
        for i in 0..10 {
            let _ = pacer.try_acquire(&format!("host-{i}.lab.local"));
        }
        assert!(pacer.host_stats().len() <= 4);
    }
}

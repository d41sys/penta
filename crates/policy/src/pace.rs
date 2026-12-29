//! Per-host token-bucket egress pacer & Adaptive Target Noise Governor profiles
//! (`off | quiet | balanced | aggressive`) with rolling distress/latency circuit breaking
//! and per-host observability.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
// The runtime's clock, so tests can pause and advance it.
use tokio::time::Instant;

const MIN_RPS: f64 = 0.1;
const MAX_RPS: f64 = 1_000.0;
const DEFAULT_RPS: f64 = 10.0;

const MIN_BURST: f64 = 1.0;
const MAX_BURST: f64 = 1_000.0;
const DEFAULT_BURST: f64 = 20.0;

/// Maximum number of distinct host buckets retained in memory at once.
pub const MAX_HOST_BUCKETS: usize = 4_096;

/// Fixed capacity of the per-host rolling outcome window used by the adaptive governor.
pub const MAX_WINDOW_SAMPLES: usize = 64;

/// Hard upper bound on adaptive circuit-breaker exponential backoff in milliseconds (60 seconds).
pub const MAX_BACKOFF_MS: u64 = 60_000;

/// Retry hint returned to concurrent callers while a single `HalfOpen` probe is in flight.
const HALF_OPEN_BUSY_RETRY_MS: u64 = 100;

/// Failsafe upper bound for an abandoned `HalfOpen` probe before another probe may be admitted.
const HALF_OPEN_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Protective circuit-breaker state for a single host bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    #[default]
    Closed,
    HalfOpen,
    Open,
}

/// Configuration for the per-host rolling Adaptive Target Noise Governor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GovernorConfig {
    /// Minimum samples in the rolling window before the circuit breaker can open (`1..=MAX_WINDOW_SAMPLES`).
    pub min_samples: usize,
    /// Distress ratio (`429 | 502 | 503 | 504`) in `0.0..=1.0` that trips the circuit breaker.
    pub distress_threshold: f64,
    /// Rolling p95 latency threshold in milliseconds that trips the circuit breaker (`>= 1`).
    pub latency_spike_ms: u64,
    /// Initial backoff duration in milliseconds on first trip (`1..=MAX_BACKOFF_MS`).
    pub base_backoff_ms: u64,
    /// Maximum backoff duration in milliseconds (`base_backoff_ms..=MAX_BACKOFF_MS`).
    pub max_backoff_ms: u64,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self::for_profile(NoiseProfile::Balanced)
    }
}

impl GovernorConfig {
    /// Default governor thresholds tuned for a [`NoiseProfile`].
    #[must_use]
    pub fn for_profile(profile: NoiseProfile) -> Self {
        match profile {
            NoiseProfile::Off => Self {
                min_samples: MAX_WINDOW_SAMPLES,
                distress_threshold: 1.0,
                latency_spike_ms: u64::MAX,
                base_backoff_ms: 1,
                max_backoff_ms: MAX_BACKOFF_MS,
            },
            NoiseProfile::Quiet => Self {
                min_samples: 4,
                distress_threshold: 0.25,
                latency_spike_ms: 3_000,
                base_backoff_ms: 4_000,
                max_backoff_ms: MAX_BACKOFF_MS,
            },
            NoiseProfile::Balanced => Self {
                min_samples: 5,
                distress_threshold: 0.40,
                latency_spike_ms: 5_000,
                base_backoff_ms: 1_500,
                max_backoff_ms: MAX_BACKOFF_MS,
            },
            NoiseProfile::Aggressive => Self {
                min_samples: 8,
                distress_threshold: 0.60,
                latency_spike_ms: 8_000,
                base_backoff_ms: 500,
                max_backoff_ms: MAX_BACKOFF_MS,
            },
        }
    }

    /// Validate custom governor thresholds fail-closed (finite `0.0..=1.0` ratios and bounded limits).
    pub fn validate(&self) -> Result<(), PacerError> {
        if self.min_samples == 0 || self.min_samples > MAX_WINDOW_SAMPLES {
            return Err(PacerError::InvalidGovernorConfig(format!(
                "min_samples must be in 1..={MAX_WINDOW_SAMPLES} (got {})",
                self.min_samples
            )));
        }
        if !self.distress_threshold.is_finite() || !(0.0..=1.0).contains(&self.distress_threshold) {
            return Err(PacerError::InvalidGovernorConfig(format!(
                "distress_threshold must be a finite ratio in 0.0..=1.0 (got {})",
                self.distress_threshold
            )));
        }
        if self.latency_spike_ms == 0 {
            return Err(PacerError::InvalidGovernorConfig(
                "latency_spike_ms must be >= 1".to_string(),
            ));
        }
        if self.base_backoff_ms == 0 || self.base_backoff_ms > MAX_BACKOFF_MS {
            return Err(PacerError::InvalidGovernorConfig(format!(
                "base_backoff_ms must be in 1..={MAX_BACKOFF_MS} (got {})",
                self.base_backoff_ms
            )));
        }
        if self.max_backoff_ms < self.base_backoff_ms || self.max_backoff_ms > MAX_BACKOFF_MS {
            return Err(PacerError::InvalidGovernorConfig(format!(
                "max_backoff_ms must be in {}..={MAX_BACKOFF_MS} (got {})",
                self.base_backoff_ms, self.max_backoff_ms
            )));
        }
        Ok(())
    }
}

/// Errors returned by [`EgressPacer`] fail-closed circuit-breaker checks and configuration validation.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum PacerError {
    #[error(
        "adaptive noise governor circuit open for '{host}' (retry after {retry_after_ms}ms, distress ratio {distress_ratio:.2}, p95 latency {p95_latency_ms}ms)"
    )]
    CircuitOpen {
        host: String,
        retry_after_ms: u64,
        distress_ratio: f64,
        p95_latency_ms: u64,
    },
    #[error("invalid noise governor configuration: {0}")]
    InvalidGovernorConfig(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPaceStats {
    pub host: String,
    pub requests_total: u64,
    pub throttle_events: u64,
    pub backoff_active: bool,
}

/// Point-in-time health snapshot of a host bucket in the Adaptive Target Noise Governor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostHealthSnapshot {
    pub host: String,
    pub circuit_state: CircuitState,
    pub window_samples: usize,
    pub distress_count: usize,
    pub distress_ratio: f64,
    pub p95_latency_ms: u64,
    pub consecutive_trips: u32,
    pub retry_after_ms: u64,
    pub half_open_in_flight: bool,
    pub requests_total: u64,
    pub throttle_events: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct OutcomeSample {
    status_code: u16,
    latency_ms: u64,
}

#[derive(Debug, Clone)]
struct RollingWindow {
    samples: [OutcomeSample; MAX_WINDOW_SAMPLES],
    head: usize,
    len: usize,
}

impl RollingWindow {
    fn new() -> Self {
        Self {
            samples: [OutcomeSample::default(); MAX_WINDOW_SAMPLES],
            head: 0,
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    fn push(&mut self, sample: OutcomeSample) {
        self.samples[self.head] = sample;
        self.head = (self.head + 1) % MAX_WINDOW_SAMPLES;
        if self.len < MAX_WINDOW_SAMPLES {
            self.len += 1;
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn distress_count(&self) -> usize {
        self.samples[..self.len]
            .iter()
            .filter(|s| is_distress_status(s.status_code))
            .count()
    }

    fn distress_ratio(&self) -> f64 {
        if self.len == 0 {
            return 0.0;
        }
        self.distress_count() as f64 / self.len as f64
    }

    fn p95_latency_ms(&self) -> u64 {
        if self.len == 0 {
            return 0;
        }
        let mut scratch = [0u64; MAX_WINDOW_SAMPLES];
        for (dst, src) in scratch[..self.len]
            .iter_mut()
            .zip(&self.samples[..self.len])
        {
            *dst = src.latency_ms;
        }
        let active = &mut scratch[..self.len];
        active.sort_unstable();
        let rank = (self.len.saturating_mul(95)).div_ceil(100);
        let idx = rank.saturating_sub(1).min(self.len - 1);
        active[idx]
    }
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
    requests_total: u64,
    throttle_events: u64,
    backoff_until: Option<Instant>,
    window: RollingWindow,
    circuit_state: CircuitState,
    circuit_open_until: Option<Instant>,
    consecutive_trips: u32,
    half_open_in_flight: bool,
    half_open_since: Option<Instant>,
    /// Requests in flight, when the profile bounds them.
    slots: Option<Arc<Semaphore>>,
}

impl Bucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
            requests_total: 0,
            throttle_events: 0,
            backoff_until: None,
            window: RollingWindow::new(),
            circuit_state: CircuitState::Closed,
            circuit_open_until: None,
            consecutive_trips: 0,
            half_open_in_flight: false,
            half_open_since: None,
            slots: None,
        }
    }
}

enum AcquireDecision {
    Granted,
    Wait(Duration),
    CircuitOpen {
        host: String,
        retry_after_ms: u64,
        distress_ratio: f64,
        p95_latency_ms: u64,
    },
}

/// The room one request in flight takes on its host. Held until the answer is read; dropping it
/// lets the next request of that host go.
#[derive(Debug, Default)]
#[must_use = "the host has room for the next request as soon as this is dropped"]
pub struct PaceSlot {
    _permit: Option<OwnedSemaphorePermit>,
}

/// Thread-safe per-host token-bucket rate limiter with Adaptive Target Noise Governor circuit breaking.
#[derive(Debug, Clone)]
pub struct EgressPacer {
    profile: NoiseProfile,
    config: PaceConfig,
    governor: GovernorConfig,
    backoff_on_429: Duration,
    /// Requests in flight allowed per host; 0 is no bound.
    max_concurrency: usize,
    /// The most a send is held back at random.
    jitter_ms: u64,
    max_buckets: usize,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl EgressPacer {
    #[must_use]
    pub fn new(config: PaceConfig) -> Self {
        Self {
            profile: NoiseProfile::Balanced,
            config: sanitize_pace_config(config),
            governor: GovernorConfig::for_profile(NoiseProfile::Balanced),
            backoff_on_429: Duration::from_millis(1500),
            max_concurrency: 0,
            jitter_ms: 0,
            max_buckets: MAX_HOST_BUCKETS,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn from_profile(profile: NoiseProfile) -> Self {
        let spec = profile.spec();
        let governed = profile != NoiseProfile::Off;
        Self {
            profile,
            config: sanitize_pace_config(PaceConfig {
                requests_per_second: spec.requests_per_second,
                burst: spec.burst,
            }),
            governor: GovernorConfig::for_profile(profile),
            backoff_on_429: Duration::from_millis(spec.backoff_on_429_ms),
            max_concurrency: if governed {
                spec.max_concurrency as usize
            } else {
                0
            },
            jitter_ms: spec.jitter_ms,
            max_buckets: MAX_HOST_BUCKETS,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Attach a validated custom [`GovernorConfig`] to this pacer.
    pub fn with_governor(mut self, governor: GovernorConfig) -> Result<Self, PacerError> {
        governor.validate()?;
        self.governor = governor;
        Ok(self)
    }

    #[must_use]
    pub fn profile(&self) -> NoiseProfile {
        self.profile
    }

    #[must_use]
    pub fn governor_config(&self) -> GovernorConfig {
        self.governor
    }

    /// Record an HTTP response from `host`: its status, as [`Self::record_outcome`] with no
    /// latency, and its `Retry-After` header, as [`Self::honor_retry_after`].
    pub fn record_status(&self, host: &str, status_code: u16, retry_after: Option<&str>) {
        self.record_outcome(host, status_code, 0);
        self.honor_retry_after(host, status_code, retry_after);
    }

    /// Hold `host` back as long as the `Retry-After` of a `429` or `503` asks (delta-seconds or
    /// HTTP-date), at most [`MAX_BACKOFF_MS`]. Other statuses and unreadable values change
    /// nothing, and a longer delay already in force stays.
    pub fn honor_retry_after(&self, host: &str, status_code: u16, retry_after: Option<&str>) {
        if self.profile == NoiseProfile::Off || !matches!(status_code, 429 | 503) {
            return;
        }
        let Some(delay) =
            retry_after.and_then(|value| parse_retry_after(value, OffsetDateTime::now_utc()))
        else {
            return;
        };
        let key = normalize_host_key(host);
        let now = Instant::now();
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(&key) {
            prune_buckets(&mut map, now, self.max_buckets);
        }
        let bucket = map
            .entry(key)
            .or_insert_with(|| Bucket::new(self.config.burst, now));
        bucket.backoff_until = bucket.backoff_until.max(now.checked_add(delay));
    }

    /// Record an HTTP response status and observed round-trip latency for `host`, updating the
    /// fixed-capacity rolling window and adaptive circuit-breaker state machine.
    pub fn record_outcome(&self, host: &str, status_code: u16, latency_ms: u64) {
        if self.profile == NoiseProfile::Off {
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
        let bucket = map
            .entry(key)
            .or_insert_with(|| Bucket::new(self.config.burst, now));

        advance_circuit_state(bucket, now);

        let distress = is_distress_status(status_code);
        let latency_spike = latency_ms >= self.governor.latency_spike_ms;
        if distress {
            bucket.throttle_events = bucket.throttle_events.saturating_add(1);
        }

        let sample = OutcomeSample {
            status_code,
            latency_ms,
        };

        match bucket.circuit_state {
            CircuitState::HalfOpen => {
                bucket.half_open_in_flight = false;
                bucket.half_open_since = None;
                if !distress && !latency_spike && is_healthy_recovery_status(status_code) {
                    bucket.circuit_state = CircuitState::Closed;
                    bucket.circuit_open_until = None;
                    bucket.consecutive_trips = 0;
                    bucket.window.clear();
                    bucket.window.push(sample);
                } else {
                    bucket.window.push(sample);
                    trip_circuit(bucket, &self.governor, now);
                }
            }
            CircuitState::Open => {
                bucket.window.push(sample);
            }
            CircuitState::Closed => {
                bucket.window.push(sample);
                let mut tripped = false;
                if bucket.window.len() >= self.governor.min_samples {
                    let distress_tripped = bucket.window.distress_count() > 0
                        && bucket.window.distress_ratio() >= self.governor.distress_threshold;
                    let latency_tripped =
                        bucket.window.p95_latency_ms() >= self.governor.latency_spike_ms;
                    if distress_tripped || latency_tripped {
                        trip_circuit(bucket, &self.governor, now);
                        tripped = true;
                    }
                }
                if !tripped && matches!(status_code, 429 | 503) && !self.backoff_on_429.is_zero() {
                    bucket.last_refill = now;
                    bucket.tokens = bucket.tokens.min(1.0);
                    bucket.backoff_until = bucket
                        .backoff_until
                        .max(now.checked_add(self.backoff_on_429));
                }
            }
        }
    }

    /// Snapshot adaptive governor health & circuit state for `host`.
    #[must_use]
    pub fn host_health(&self, host: &str) -> HostHealthSnapshot {
        let key = normalize_host_key(host);
        let now = Instant::now();
        let map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(bucket) = map.get(&key) else {
            return HostHealthSnapshot {
                host: key,
                circuit_state: CircuitState::Closed,
                window_samples: 0,
                distress_count: 0,
                distress_ratio: 0.0,
                p95_latency_ms: 0,
                consecutive_trips: 0,
                retry_after_ms: 0,
                half_open_in_flight: false,
                requests_total: 0,
                throttle_events: 0,
            };
        };

        let (circuit_state, retry_after_ms, half_open_in_flight) =
            effective_circuit_snapshot(bucket, now);
        HostHealthSnapshot {
            host: key,
            circuit_state,
            window_samples: bucket.window.len(),
            distress_count: bucket.window.distress_count(),
            distress_ratio: bucket.window.distress_ratio(),
            p95_latency_ms: bucket.window.p95_latency_ms(),
            consecutive_trips: bucket.consecutive_trips,
            retry_after_ms,
            half_open_in_flight,
            requests_total: bucket.requests_total,
            throttle_events: bucket.throttle_events,
        }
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
                backoff_active: b.backoff_until.is_some_and(|until| until > now)
                    || b.circuit_open_until.is_some_and(|until| until > now),
            })
            .collect();
        out.sort_by(|a, b| a.host.cmp(&b.host));
        out
    }

    /// Non-blocking attempt to consume one request token for `host`.
    #[must_use]
    pub fn try_acquire(&self, host: &str) -> bool {
        matches!(self.evaluate_acquire(host), AcquireDecision::Granted)
    }

    /// Wait for `host` to have room for one more request in flight.
    async fn room(&self, host: &str) -> PaceSlot {
        if self.max_concurrency == 0 {
            return PaceSlot::default();
        }
        let key = normalize_host_key(host);
        let slots = {
            let now = Instant::now();
            let mut map = self
                .buckets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !map.contains_key(&key) {
                prune_buckets(&mut map, now, self.max_buckets);
            }
            let bucket = map
                .entry(key)
                .or_insert_with(|| Bucket::new(self.config.burst, now));
            Arc::clone(
                bucket
                    .slots
                    .get_or_insert_with(|| Arc::new(Semaphore::new(self.max_concurrency))),
            )
        };
        // Never closed, so this only waits.
        PaceSlot {
            _permit: slots.acquire_owned().await.ok(),
        }
    }

    async fn jitter(&self) {
        if self.jitter_ms > 0 {
            let ms = rand::random::<u64>() % (self.jitter_ms + 1);
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }

    /// [`Self::acquire`], failing closed with [`PacerError::CircuitOpen`] if the host's adaptive
    /// circuit breaker is open (or a single `HalfOpen` probe is already in flight).
    pub async fn acquire_checked(&self, host: &str) -> Result<PaceSlot, PacerError> {
        let slot = self.room(host).await;
        loop {
            match self.evaluate_acquire(host) {
                AcquireDecision::Granted => {
                    self.jitter().await;
                    return Ok(slot);
                }
                AcquireDecision::Wait(wait) => tokio::time::sleep(wait).await,
                AcquireDecision::CircuitOpen {
                    host,
                    retry_after_ms,
                    distress_ratio,
                    p95_latency_ms,
                } => {
                    return Err(PacerError::CircuitOpen {
                        host,
                        retry_after_ms,
                        distress_ratio,
                        p95_latency_ms,
                    });
                }
            }
        }
    }

    /// Wait for the profile's leave to send one request to `host`: room among those in flight,
    /// a token of the rate (through any backoff), then the jitter. Hold the slot until the
    /// answer is in.
    pub async fn acquire(&self, host: &str) -> PaceSlot {
        let slot = self.room(host).await;
        loop {
            match self.evaluate_acquire(host) {
                AcquireDecision::Granted => {
                    self.jitter().await;
                    return slot;
                }
                AcquireDecision::Wait(wait) => tokio::time::sleep(wait).await,
                AcquireDecision::CircuitOpen { retry_after_ms, .. } => {
                    let wait = Duration::from_millis(retry_after_ms.clamp(1, MAX_BACKOFF_MS));
                    tokio::time::sleep(wait).await;
                }
            }
        }
    }

    fn evaluate_acquire(&self, host: &str) -> AcquireDecision {
        let key = normalize_host_key(host);
        let now = Instant::now();
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(&key) {
            prune_buckets(&mut map, now, self.max_buckets);
        }
        let bucket = map
            .entry(key.clone())
            .or_insert_with(|| Bucket::new(self.config.burst, now));

        if self.profile == NoiseProfile::Off {
            bucket.last_refill = now;
            bucket.requests_total = bucket.requests_total.saturating_add(1);
            return AcquireDecision::Granted;
        }

        advance_circuit_state(bucket, now);

        if bucket.circuit_state == CircuitState::Open {
            let until = bucket.circuit_open_until.max(bucket.backoff_until);
            let retry_after_ms = until.map_or(1, |until| {
                duration_to_retry_ms(until.saturating_duration_since(now))
            });
            return AcquireDecision::CircuitOpen {
                host: key,
                retry_after_ms,
                distress_ratio: bucket.window.distress_ratio(),
                p95_latency_ms: bucket.window.p95_latency_ms(),
            };
        }

        // A delay the server asked for also holds back a `HalfOpen` probe.
        if let Some(until) = bucket.backoff_until {
            if until > now {
                return AcquireDecision::Wait(until.saturating_duration_since(now));
            }
            bucket.backoff_until = None;
            bucket.last_refill = now;
            bucket.tokens = bucket.tokens.min(1.0);
        }

        if bucket.circuit_state == CircuitState::HalfOpen {
            if bucket.half_open_in_flight {
                return AcquireDecision::CircuitOpen {
                    host: key,
                    retry_after_ms: HALF_OPEN_BUSY_RETRY_MS,
                    distress_ratio: bucket.window.distress_ratio(),
                    p95_latency_ms: bucket.window.p95_latency_ms(),
                };
            }
            bucket.half_open_in_flight = true;
            bucket.half_open_since = Some(now);
            bucket.last_refill = now;
            bucket.tokens = 0.0;
            bucket.requests_total = bucket.requests_total.saturating_add(1);
            return AcquireDecision::Granted;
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
            AcquireDecision::Granted
        } else {
            let deficit = (1.0 - bucket.tokens).max(0.0);
            let secs = (deficit / self.config.requests_per_second).clamp(0.005, 60.0);
            AcquireDecision::Wait(Duration::from_secs_f64(secs))
        }
    }
}

const fn is_distress_status(status_code: u16) -> bool {
    matches!(status_code, 429 | 502 | 503 | 504)
}

const fn is_healthy_recovery_status(status_code: u16) -> bool {
    status_code >= 200 && status_code <= 499 && status_code != 429
}

/// A `Retry-After` value as the delay from `now`: delta-seconds or an IMF-fixdate HTTP-date,
/// clamped to [`MAX_BACKOFF_MS`]. A past date and anything else is no delay.
fn parse_retry_after(value: &str, now: OffsetDateTime) -> Option<Duration> {
    let value = value.trim();
    let delay = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        // Digits too long for a u64 still mean "very long".
        Duration::from_secs(value.parse().unwrap_or(u64::MAX))
    } else {
        Duration::try_from(OffsetDateTime::parse(value, &Rfc2822).ok()? - now).ok()?
    };
    Some(delay.min(Duration::from_millis(MAX_BACKOFF_MS)))
}

fn compute_backoff_ms(governor: &GovernorConfig, consecutive_trips: u32) -> u64 {
    let shift = consecutive_trips.saturating_sub(1).min(10);
    let multiplier = 1u64 << shift;
    let max_ms = governor.max_backoff_ms.min(MAX_BACKOFF_MS);
    governor
        .base_backoff_ms
        .saturating_mul(multiplier)
        .min(max_ms)
        .max(1)
}

fn duration_to_retry_ms(d: Duration) -> u64 {
    let millis = d.as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX).max(1)
}

fn advance_circuit_state(bucket: &mut Bucket, now: Instant) {
    if bucket.circuit_state == CircuitState::Open
        && bucket.circuit_open_until.is_none_or(|until| until <= now)
    {
        bucket.circuit_state = CircuitState::HalfOpen;
        bucket.circuit_open_until = None;
        bucket.half_open_in_flight = false;
        bucket.half_open_since = None;
        if bucket.backoff_until.is_some_and(|until| until <= now) {
            bucket.backoff_until = None;
        }
        bucket.last_refill = now;
        bucket.tokens = bucket.tokens.min(1.0);
    }
    if bucket.circuit_state == CircuitState::HalfOpen
        && bucket.half_open_in_flight
        && bucket
            .half_open_since
            .is_some_and(|since| now.saturating_duration_since(since) >= HALF_OPEN_PROBE_TIMEOUT)
    {
        bucket.half_open_in_flight = false;
        bucket.half_open_since = None;
    }
}

fn effective_circuit_snapshot(bucket: &Bucket, now: Instant) -> (CircuitState, u64, bool) {
    match bucket.circuit_state {
        CircuitState::Open => {
            if let Some(until) = bucket.circuit_open_until
                && until > now
            {
                return (
                    CircuitState::Open,
                    duration_to_retry_ms(until.saturating_duration_since(now)),
                    false,
                );
            }
            (CircuitState::HalfOpen, 0, false)
        }
        CircuitState::HalfOpen => {
            let in_flight = bucket.half_open_in_flight
                && !bucket.half_open_since.is_some_and(|since| {
                    now.saturating_duration_since(since) >= HALF_OPEN_PROBE_TIMEOUT
                });
            let retry_after_ms = if in_flight {
                HALF_OPEN_BUSY_RETRY_MS
            } else {
                0
            };
            (CircuitState::HalfOpen, retry_after_ms, in_flight)
        }
        CircuitState::Closed => (CircuitState::Closed, 0, false),
    }
}

fn trip_circuit(bucket: &mut Bucket, governor: &GovernorConfig, now: Instant) {
    bucket.consecutive_trips = bucket.consecutive_trips.saturating_add(1);
    let backoff_ms = compute_backoff_ms(governor, bucket.consecutive_trips);
    let backoff = Duration::from_millis(backoff_ms);
    bucket.circuit_state = CircuitState::Open;
    bucket.circuit_open_until = now.checked_add(backoff);
    bucket.backoff_until = bucket.backoff_until.max(bucket.circuit_open_until);
    bucket.half_open_in_flight = false;
    bucket.half_open_since = None;
    bucket.last_refill = now;
    bucket.tokens = bucket.tokens.min(1.0);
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

/// One bucket per host whichever port is asked: some senders name `host:port`, others `host`,
/// and it is the same machine that answers.
fn normalize_host_key(host: &str) -> String {
    let host = host.trim();
    let bare = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => match host.split_once(':') {
            Some((name, port)) if !port.contains(':') => name,
            _ => host,
        },
    };
    bare.trim_end_matches('.').to_ascii_lowercase()
}

fn prune_buckets(map: &mut HashMap<String, Bucket>, now: Instant, max_buckets: usize) {
    let limit = max_buckets.max(1);
    if map.len() < limit {
        return;
    }
    map.retain(|_, b| {
        b.backoff_until.is_some_and(|u| u > now)
            || b.circuit_open_until.is_some_and(|u| u > now)
            || b.circuit_state != CircuitState::Closed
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
        pacer.record_status("api.lab.local", 429, None);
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
        pacer.record_status("lab.local", 429, None);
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

    #[test]
    fn rolling_window_is_fixed_capacity_and_tracks_distress_and_p95() {
        let mut window = RollingWindow::new();
        assert_eq!(window.len(), 0);
        assert_eq!(window.distress_ratio(), 0.0);
        assert_eq!(window.p95_latency_ms(), 0);

        // Fill completely with distress codes (429/502/503/504) and high latency
        let distress_codes = [429u16, 502, 503, 504];
        for i in 0..MAX_WINDOW_SAMPLES {
            window.push(OutcomeSample {
                status_code: distress_codes[i % distress_codes.len()],
                latency_ms: 1_000 + i as u64,
            });
        }
        assert_eq!(window.len(), MAX_WINDOW_SAMPLES);
        assert_eq!(window.distress_count(), MAX_WINDOW_SAMPLES);
        assert!((window.distress_ratio() - 1.0).abs() < f64::EPSILON);
        // 95th percentile of 64 items: ceil(64 * 95 / 100) = 61 -> index 60 -> 1060ms
        assert_eq!(window.p95_latency_ms(), 1_060);

        // Overwrite entire ring buffer with 64 healthy low-latency samples
        for i in 0..MAX_WINDOW_SAMPLES {
            window.push(OutcomeSample {
                status_code: 200,
                latency_ms: (i as u64) + 1,
            });
        }
        assert_eq!(window.len(), MAX_WINDOW_SAMPLES);
        assert_eq!(window.distress_count(), 0);
        assert_eq!(window.distress_ratio(), 0.0);
        // 95th percentile of 1..=64 -> index 60 -> 61ms
        assert_eq!(window.p95_latency_ms(), 61);
    }

    #[test]
    fn governor_config_validates_finite_ratios_and_bounds() {
        let base = GovernorConfig {
            min_samples: 4,
            distress_threshold: 0.5,
            latency_spike_ms: 2_000,
            base_backoff_ms: 50,
            max_backoff_ms: 1_000,
        };
        assert!(base.validate().is_ok());
        assert!(
            GovernorConfig {
                distress_threshold: 0.0,
                ..base
            }
            .validate()
            .is_ok()
        );
        assert!(
            GovernorConfig {
                distress_threshold: 1.0,
                ..base
            }
            .validate()
            .is_ok()
        );

        for bad_ratio in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
            let bad = GovernorConfig {
                distress_threshold: bad_ratio,
                ..base
            };
            assert!(matches!(
                bad.validate(),
                Err(PacerError::InvalidGovernorConfig(_))
            ));
            let res = EgressPacer::from_profile(NoiseProfile::Balanced).with_governor(bad);
            assert!(matches!(res, Err(PacerError::InvalidGovernorConfig(_))));
        }

        for bad_cfg in [
            GovernorConfig {
                min_samples: 0,
                ..base
            },
            GovernorConfig {
                min_samples: MAX_WINDOW_SAMPLES + 1,
                ..base
            },
            GovernorConfig {
                latency_spike_ms: 0,
                ..base
            },
            GovernorConfig {
                base_backoff_ms: 0,
                ..base
            },
            GovernorConfig {
                base_backoff_ms: MAX_BACKOFF_MS + 1,
                max_backoff_ms: MAX_BACKOFF_MS + 1,
                ..base
            },
            GovernorConfig {
                base_backoff_ms: 500,
                max_backoff_ms: 250,
                ..base
            },
            GovernorConfig {
                max_backoff_ms: MAX_BACKOFF_MS + 1,
                ..base
            },
        ] {
            assert!(matches!(
                bad_cfg.validate(),
                Err(PacerError::InvalidGovernorConfig(_))
            ));
        }
    }

    #[test]
    fn clamped_exponential_backoff_never_overflows_and_caps_at_max() {
        let cfg = GovernorConfig {
            min_samples: 4,
            distress_threshold: 0.5,
            latency_spike_ms: 5_000,
            base_backoff_ms: 1_000,
            max_backoff_ms: MAX_BACKOFF_MS,
        };
        assert_eq!(compute_backoff_ms(&cfg, 1), 1_000);
        assert_eq!(compute_backoff_ms(&cfg, 2), 2_000);
        assert_eq!(compute_backoff_ms(&cfg, 3), 4_000);
        assert_eq!(compute_backoff_ms(&cfg, 4), 8_000);
        assert_eq!(compute_backoff_ms(&cfg, 7), MAX_BACKOFF_MS);
        assert_eq!(compute_backoff_ms(&cfg, 100), MAX_BACKOFF_MS);
        assert_eq!(compute_backoff_ms(&cfg, u32::MAX), MAX_BACKOFF_MS);
    }

    #[tokio::test]
    async fn distress_ratio_trips_circuit_and_fails_closed_per_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 500.0,
            burst: 500.0,
        })
        .with_governor(GovernorConfig {
            min_samples: 4,
            distress_threshold: 0.5,
            latency_spike_ms: 5_000,
            base_backoff_ms: 200,
            max_backoff_ms: 2_000,
        })?;

        // 3 samples below min_samples=4 do not trip even with distress
        pacer.record_outcome("target-a.lab.local", 200, 10);
        pacer.record_outcome("target-a.lab.local", 502, 15);
        pacer.record_outcome("target-a.lab.local", 504, 20);
        assert_eq!(
            pacer.host_health("target-a.lab.local").circuit_state,
            CircuitState::Closed
        );

        // 4th sample brings distress ratio to 2/4 = 0.50 >= 0.50 -> circuit opens
        pacer.record_outcome("TARGET-A.LAB.LOCAL.", 200, 12);
        let health = pacer.host_health("target-a.lab.local");
        assert_eq!(health.circuit_state, CircuitState::Open);
        assert_eq!(health.window_samples, 4);
        assert_eq!(health.distress_count, 2);
        assert!((health.distress_ratio - 0.5).abs() < f64::EPSILON);
        assert_eq!(health.consecutive_trips, 1);
        assert!(health.retry_after_ms > 0);

        let err = pacer.acquire_checked("target-a.lab.local").await;
        assert!(matches!(
            err,
            Err(PacerError::CircuitOpen {
                ref host,
                retry_after_ms,
                distress_ratio,
                p95_latency_ms,
            }) if host == "target-a.lab.local"
                && retry_after_ms > 0
                && (distress_ratio - 0.5).abs() < f64::EPSILON
                && p95_latency_ms == 20
        ));

        // Independent host stays Closed and unaffected
        assert!(pacer.acquire_checked("target-b.lab.local").await.is_ok());
        assert_eq!(
            pacer.host_health("target-b.lab.local").circuit_state,
            CircuitState::Closed
        );
        Ok(())
    }

    #[tokio::test]
    async fn latency_spike_trips_circuit_even_on_200_ok() -> Result<(), Box<dyn std::error::Error>>
    {
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 500.0,
            burst: 500.0,
        })
        .with_governor(GovernorConfig {
            min_samples: 4,
            distress_threshold: 0.5,
            latency_spike_ms: 1_500,
            base_backoff_ms: 150,
            max_backoff_ms: 1_000,
        })?;

        pacer.record_outcome("slow.lab.local", 200, 100);
        pacer.record_outcome("slow.lab.local", 200, 120);
        pacer.record_outcome("slow.lab.local", 200, 140);
        pacer.record_outcome("slow.lab.local", 200, 2_200);

        let health = pacer.host_health("slow.lab.local");
        assert_eq!(health.circuit_state, CircuitState::Open);
        assert_eq!(health.distress_count, 0);
        assert_eq!(health.p95_latency_ms, 2_200);

        let res = pacer.acquire_checked("slow.lab.local").await;
        assert!(matches!(
            res,
            Err(PacerError::CircuitOpen {
                p95_latency_ms: 2_200,
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn half_open_permits_strictly_one_probe_then_closes_or_reopens_with_backoff()
    -> Result<(), Box<dyn std::error::Error>> {
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 500.0,
            burst: 500.0,
        })
        .with_governor(GovernorConfig {
            min_samples: 2,
            distress_threshold: 0.5,
            latency_spike_ms: 5_000,
            base_backoff_ms: 40,
            max_backoff_ms: 500,
        })?;

        // Trip circuit -> Open (40ms backoff)
        pacer.record_outcome("recover.lab.local", 503, 25);
        pacer.record_outcome("recover.lab.local", 429, 30);
        assert_eq!(
            pacer.host_health("recover.lab.local").circuit_state,
            CircuitState::Open
        );

        // Wait past first backoff -> HalfOpen
        tokio::time::sleep(Duration::from_millis(55)).await;
        assert_eq!(
            pacer.host_health("recover.lab.local").circuit_state,
            CircuitState::HalfOpen
        );

        // Launch 8 concurrent callers: strictly 1 must win the HalfOpen probe
        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = pacer.clone();
            handles.push(tokio::spawn(async move {
                p.acquire_checked("recover.lab.local").await
            }));
        }
        let mut granted = 0usize;
        let mut rejected = 0usize;
        for h in handles {
            match h.await? {
                Ok(_) => granted += 1,
                Err(PacerError::CircuitOpen { .. }) => rejected += 1,
                Err(other) => return Err(format!("unexpected error: {other}").into()),
            }
        }
        assert_eq!(
            granted, 1,
            "HalfOpen must permit strictly 1 in-flight probe"
        );
        assert_eq!(
            rejected, 7,
            "all concurrent stampede callers must fail closed"
        );
        assert!(pacer.host_health("recover.lab.local").half_open_in_flight);

        // Probe fails with distress -> re-opens with doubled backoff (80ms)
        pacer.record_outcome("recover.lab.local", 503, 20);
        let reopened = pacer.host_health("recover.lab.local");
        assert_eq!(reopened.circuit_state, CircuitState::Open);
        assert_eq!(reopened.consecutive_trips, 2);
        assert!(!reopened.half_open_in_flight);
        assert!(
            reopened.retry_after_ms > 45,
            "second trip backoff must exceed base 40ms (got {}ms)",
            reopened.retry_after_ms
        );

        // Wait past second backoff (~80ms) -> HalfOpen again, probe succeeds with 404 (valid 4xx != 429)
        tokio::time::sleep(Duration::from_millis(95)).await;
        let _ = pacer.acquire_checked("recover.lab.local").await?;
        pacer.record_outcome("recover.lab.local", 404, 15);

        let closed = pacer.host_health("recover.lab.local");
        assert_eq!(closed.circuit_state, CircuitState::Closed);
        assert_eq!(closed.consecutive_trips, 0);
        assert!(!closed.half_open_in_flight);

        // Subsequent healthy responses must NOT immediately re-trip from stale pre-outage distress
        for _ in 0..5 {
            pacer.record_outcome("recover.lab.local", 200, 10);
        }
        assert_eq!(
            pacer.host_health("recover.lab.local").circuit_state,
            CircuitState::Closed
        );
        Ok(())
    }

    #[tokio::test]
    async fn noise_profile_off_never_trips_circuit_or_throttles()
    -> Result<(), Box<dyn std::error::Error>> {
        let pacer = EgressPacer::from_profile(NoiseProfile::Off);
        for _ in 0..20 {
            pacer.record_outcome("off.lab.local", 503, 99_999);
            pacer.record_outcome("off.lab.local", 429, 99_999);
        }
        let _ = pacer.acquire_checked("off.lab.local").await?;
        let health = pacer.host_health("off.lab.local");
        assert_eq!(health.circuit_state, CircuitState::Closed);
        assert_eq!(health.retry_after_ms, 0);
        assert_eq!(health.throttle_events, 0);
        Ok(())
    }

    #[tokio::test]
    async fn backward_compatible_acquire_waits_boundedly_for_open_circuit()
    -> Result<(), Box<dyn std::error::Error>> {
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 500.0,
            burst: 500.0,
        })
        .with_governor(GovernorConfig {
            min_samples: 2,
            distress_threshold: 0.5,
            latency_spike_ms: 5_000,
            base_backoff_ms: 35,
            max_backoff_ms: 200,
        })?;

        // The backoff runs from the outcome that opened the circuit, so the clock starts first.
        let started = Instant::now();
        pacer.record_outcome("compat.lab.local", 502, 10);
        pacer.record_outcome("compat.lab.local", 503, 10);
        assert_eq!(
            pacer.host_health("compat.lab.local").circuit_state,
            CircuitState::Open
        );

        let _ = pacer.acquire("compat.lab.local").await;
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert_eq!(
            pacer.host_health("compat.lab.local").circuit_state,
            CircuitState::HalfOpen
        );
        Ok(())
    }
}

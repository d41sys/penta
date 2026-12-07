//! Interactive HTTP request/response breakpoint & intercept queue.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use penta_core::{Actor, EventBus, EventKind};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::oneshot;

pub const DEFAULT_MAX_PENDING_INTERCEPTS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptPhase {
    Request,
    Response,
}

/// Optional regex filter controlling which exchanges pause in the intercept queue.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptFilter {
    #[serde(default)]
    pub host_regex: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub intercept_responses: bool,
}

/// Snapshot of a live HTTP message paused waiting for operator decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingIntercept {
    pub id: u64,
    pub phase: InterceptPhase,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: Option<u16>,
    pub headers: BTreeMap<String, String>,
    pub body_utf8: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

/// Operator resolution for a paused HTTP message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InterceptResolution {
    Forward,
    Modify {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        status_code: Option<u16>,
        headers: BTreeMap<String, String>,
        body_utf8: String,
    },
    Drop {
        #[serde(default = "default_drop_status")]
        status_code: u16,
        #[serde(default)]
        reason: String,
    },
}

const fn default_drop_status() -> u16 {
    499
}

#[derive(Debug, Clone, Default)]
enum CompiledRegexFilter {
    #[default]
    Any,
    Valid(Regex),
    Invalid,
}

impl CompiledRegexFilter {
    fn from_opt_lossy(pattern: Option<&str>) -> Self {
        match pattern {
            None | Some("") => Self::Any,
            Some(raw) => match Regex::new(raw) {
                Ok(re) => Self::Valid(re),
                Err(_) => Self::Invalid,
            },
        }
    }

    fn from_opt_strict(pattern: Option<&str>) -> Result<Self, regex::Error> {
        match pattern {
            None | Some("") => Ok(Self::Any),
            Some(raw) => Ok(Self::Valid(Regex::new(raw)?)),
        }
    }

    fn matches(&self, input: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Valid(re) => re.is_match(input),
            // Invalid filter regex must fail closed (never pause all traffic)
            Self::Invalid => false,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct CompiledInterceptFilter {
    host_regex: CompiledRegexFilter,
    path_regex: CompiledRegexFilter,
    method: Option<String>,
    intercept_responses: bool,
}

impl CompiledInterceptFilter {
    fn from_lossy(filter: &InterceptFilter) -> Self {
        Self {
            host_regex: CompiledRegexFilter::from_opt_lossy(filter.host_regex.as_deref()),
            path_regex: CompiledRegexFilter::from_opt_lossy(filter.path_regex.as_deref()),
            method: filter.method.clone(),
            intercept_responses: filter.intercept_responses,
        }
    }

    fn from_strict(filter: &InterceptFilter) -> Result<Self, regex::Error> {
        Ok(Self {
            host_regex: CompiledRegexFilter::from_opt_strict(filter.host_regex.as_deref())?,
            path_regex: CompiledRegexFilter::from_opt_strict(filter.path_regex.as_deref())?,
            method: filter.method.clone(),
            intercept_responses: filter.intercept_responses,
        })
    }

    fn matches(&self, phase: InterceptPhase, method: &str, host: &str, path: &str) -> bool {
        if phase == InterceptPhase::Response && !self.intercept_responses {
            return false;
        }
        if let Some(m) = &self.method
            && !m.eq_ignore_ascii_case(method)
        {
            return false;
        }
        self.host_regex.matches(host) && self.path_regex.matches(path)
    }
}

struct PendingEntry {
    snapshot: PendingIntercept,
    tx: oneshot::Sender<InterceptResolution>,
}

/// Thread-safe live breakpoint controller attached to `RunningProxy`.
#[derive(Clone)]
pub struct InterceptController {
    enabled: Arc<AtomicBool>,
    next_id: Arc<AtomicU64>,
    filter: Arc<Mutex<CompiledInterceptFilter>>,
    pending: Arc<Mutex<BTreeMap<u64, PendingEntry>>>,
    max_pending: usize,
    pause_timeout: Arc<Mutex<Option<Duration>>>,
    bus: EventBus,
}

impl std::fmt::Debug for InterceptController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterceptController")
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .field("max_pending", &self.max_pending)
            .finish_non_exhaustive()
    }
}

impl InterceptController {
    #[must_use]
    pub fn new(bus: EventBus) -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(false)),
            next_id: Arc::new(AtomicU64::new(1)),
            filter: Arc::new(Mutex::new(CompiledInterceptFilter::default())),
            pending: Arc::new(Mutex::new(BTreeMap::new())),
            max_pending: DEFAULT_MAX_PENDING_INTERCEPTS,
            pause_timeout: Arc::new(Mutex::new(None)),
            bus,
        }
    }

    #[must_use]
    pub const fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    #[must_use]
    pub fn with_pause_timeout(self, timeout: Option<Duration>) -> Self {
        self.set_pause_timeout(timeout);
        self
    }

    pub fn set_pause_timeout(&self, timeout: Option<Duration>) {
        *self
            .pause_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = timeout;
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Enable or disable interactive intercept. Disabling updates the flag and drains all paused
    /// items atomically under the pending mutex so in-flight connections can never deadlock.
    pub fn set_enabled(&self, enabled: bool) {
        let drained: Vec<(u64, PendingEntry)> = {
            let mut map = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.enabled.store(enabled, Ordering::SeqCst);
            if enabled {
                Vec::new()
            } else {
                std::mem::take(&mut *map).into_iter().collect()
            }
        };
        for (id, entry) in drained {
            let _ = entry.tx.send(InterceptResolution::Forward);
            self.bus.publish_with_payload(
                Actor::System,
                EventKind::TrafficInterceptResolved,
                format!("Auto-forwarded intercept #{id} (intercept disabled)"),
                json!({ "intercept_id": id, "action": "forward" }),
            );
        }
    }

    /// Set the active intercept filter. Invalid regex patterns fail safely (never matching)
    /// rather than pausing all traffic.
    pub fn set_filter(&self, filter: InterceptFilter) {
        let compiled = CompiledInterceptFilter::from_lossy(&filter);
        *self
            .filter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = compiled;
    }

    /// Validate and set the active intercept filter, returning an error if any regex is invalid
    /// without altering the existing filter.
    pub fn try_set_filter(&self, filter: InterceptFilter) -> Result<(), regex::Error> {
        let compiled = CompiledInterceptFilter::from_strict(&filter)?;
        *self
            .filter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = compiled;
        Ok(())
    }

    #[must_use]
    pub fn list_pending(&self) -> Vec<PendingIntercept> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(|e| e.snapshot.clone())
            .collect()
    }

    /// Resolve a paused intercept by ID. Returns `true` if the ID existed and was resolved.
    pub fn resolve(&self, id: u64, resolution: InterceptResolution) -> bool {
        let entry = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
        if let Some(entry) = entry {
            let action_label = match &resolution {
                InterceptResolution::Forward => "forward",
                InterceptResolution::Modify { .. } => "modify",
                InterceptResolution::Drop { .. } => "drop",
            };
            let _ = entry.tx.send(resolution);
            self.bus.publish_with_payload(
                Actor::Operator,
                EventKind::TrafficInterceptResolved,
                format!("Resolved intercept #{id} ({action_label})"),
                json!({ "intercept_id": id, "action": action_label }),
            );
            true
        } else {
            false
        }
    }

    /// Pause a matching exchange if intercept is enabled; otherwise immediately return `Forward`.
    #[allow(clippy::too_many_arguments)]
    pub async fn maybe_pause(
        &self,
        phase: InterceptPhase,
        method: &str,
        host: &str,
        path: &str,
        status_code: Option<u16>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> InterceptResolution {
        self.maybe_pause_with_protocol(phase, method, host, path, status_code, headers, body, None)
            .await
    }

    /// Pause a matching exchange with optional protocol metadata (e.g. `"HTTP/2"` or `"HTTP/1.1"`).
    ///
    /// When `protocol` is `"HTTP/2"`, pseudo-headers are omitted from the editable header snapshot
    /// and any operator `Modify` resolution is normalized for RFC 9113 header hygiene.
    #[allow(clippy::too_many_arguments)]
    pub async fn maybe_pause_with_protocol(
        &self,
        phase: InterceptPhase,
        method: &str,
        host: &str,
        path: &str,
        status_code: Option<u16>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        protocol: Option<&str>,
    ) -> InterceptResolution {
        if !self.is_enabled() {
            return InterceptResolution::Forward;
        }
        let matches = {
            let filter = self
                .filter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            filter.matches(phase, method, host, path)
        };
        if !matches {
            return InterceptResolution::Forward;
        }

        let is_h2 = protocol.is_some_and(|p| p.eq_ignore_ascii_case("HTTP/2"));
        let snapshot_headers = if is_h2 {
            sanitize_h2_intercept_headers(headers)
        } else {
            headers.clone()
        };

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let snapshot = PendingIntercept {
            id,
            phase,
            method: method.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            status_code,
            headers: snapshot_headers,
            body_utf8: String::from_utf8_lossy(body).into_owned(),
            protocol: protocol.map(str::to_string),
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Re-check enabled INSIDE the pending mutex to eliminate the set_enabled(false) race.
            if !self.enabled.load(Ordering::SeqCst) {
                return InterceptResolution::Forward;
            }
            if map.len() >= self.max_pending {
                drop(map);
                self.bus.publish_with_payload(
                    Actor::System,
                    EventKind::TrafficInterceptResolved,
                    format!(
                        "Auto-forwarded intercept #{id} (pending queue full: max {})",
                        self.max_pending
                    ),
                    json!({
                        "intercept_id": id,
                        "action": "forward",
                        "reason": "queue_full",
                    }),
                );
                return InterceptResolution::Forward;
            }
            map.insert(id, PendingEntry { snapshot, tx });
        }

        let mut payload = json!({
            "intercept_id": id,
            "phase": phase,
            "method": method,
            "host": host,
            "path": path,
        });
        if let Some(proto) = protocol
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("protocol".to_string(), json!(proto));
        }
        self.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficInterceptPaused,
            format!("Intercept #{id} paused {phase:?}: {method} {host}{path}"),
            payload,
        );

        let pause_timeout = *self
            .pause_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let raw_resolution = match pause_timeout {
            Some(dur) => match tokio::time::timeout(dur, rx).await {
                Ok(res) => res.unwrap_or(InterceptResolution::Forward),
                Err(_) => {
                    let removed = self
                        .pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&id)
                        .is_some();
                    if removed {
                        self.bus.publish_with_payload(
                            Actor::System,
                            EventKind::TrafficInterceptResolved,
                            format!("Auto-forwarded intercept #{id} (pause timeout elapsed)"),
                            json!({
                                "intercept_id": id,
                                "action": "forward",
                                "reason": "timeout",
                            }),
                        );
                    }
                    InterceptResolution::Forward
                }
            },
            None => rx.await.unwrap_or(InterceptResolution::Forward),
        };

        if is_h2 {
            sanitize_h2_resolution(raw_resolution)
        } else {
            raw_resolution
        }
    }
}

fn sanitize_h2_intercept_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut clean = BTreeMap::new();
    for (name, value) in headers {
        if name.is_empty()
            || name.starts_with(':')
            || !name
                .bytes()
                .all(|b| b > 0x20 && b < 0x7f && b != b':' && b != b'\r' && b != b'\n')
            || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            continue;
        }
        if lower == "te" && !value.trim().eq_ignore_ascii_case("trailers") {
            continue;
        }
        clean.insert(lower, value.clone());
    }
    clean
}

fn sanitize_h2_resolution(resolution: InterceptResolution) -> InterceptResolution {
    match resolution {
        InterceptResolution::Modify {
            path,
            status_code,
            headers,
            body_utf8,
        } => {
            let safe_status =
                status_code.filter(|&code| code != 101 && (100..=599).contains(&code));
            InterceptResolution::Modify {
                path,
                status_code: safe_status,
                headers: sanitize_h2_intercept_headers(&headers),
                body_utf8,
            }
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_filter_regex_never_pauses_traffic_and_try_set_filter_rejects()
    -> Result<(), Box<dyn std::error::Error>> {
        let ctrl = InterceptController::new(EventBus::new());
        ctrl.set_enabled(true);

        // try_set_filter rejects invalid regexes
        assert!(
            ctrl.try_set_filter(InterceptFilter {
                host_regex: Some("[unclosed".to_string()),
                ..InterceptFilter::default()
            })
            .is_err()
        );
        assert!(
            ctrl.try_set_filter(InterceptFilter {
                path_regex: Some("(unclosed".to_string()),
                ..InterceptFilter::default()
            })
            .is_err()
        );

        // Even via lossy set_filter, an invalid regex MUST NOT match/pause traffic
        ctrl.set_filter(InterceptFilter {
            host_regex: Some("[unclosed".to_string()),
            ..InterceptFilter::default()
        });
        let res = tokio::time::timeout(
            Duration::from_millis(100),
            ctrl.maybe_pause(
                InterceptPhase::Request,
                "GET",
                "example.com",
                "/api",
                None,
                &BTreeMap::new(),
                b"",
            ),
        )
        .await?;
        assert_eq!(res, InterceptResolution::Forward);

        ctrl.set_filter(InterceptFilter {
            path_regex: Some("(unclosed".to_string()),
            ..InterceptFilter::default()
        });
        let res2 = tokio::time::timeout(
            Duration::from_millis(100),
            ctrl.maybe_pause(
                InterceptPhase::Request,
                "GET",
                "example.com",
                "/api",
                None,
                &BTreeMap::new(),
                b"",
            ),
        )
        .await?;
        assert_eq!(res2, InterceptResolution::Forward);
        Ok(())
    }

    #[tokio::test]
    async fn enforces_max_pending_cap_and_optional_pause_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        let ctrl = InterceptController::new(EventBus::new())
            .with_max_pending(2)
            .with_pause_timeout(Some(Duration::from_millis(120)));
        ctrl.set_enabled(true);

        let c1 = ctrl.clone();
        let t1 = tokio::spawn(async move {
            c1.maybe_pause(
                InterceptPhase::Request,
                "GET",
                "lab.local",
                "/1",
                None,
                &BTreeMap::new(),
                b"",
            )
            .await
        });
        let c2 = ctrl.clone();
        let t2 = tokio::spawn(async move {
            c2.maybe_pause(
                InterceptPhase::Request,
                "GET",
                "lab.local",
                "/2",
                None,
                &BTreeMap::new(),
                b"",
            )
            .await
        });

        // Wait until both are queued
        loop {
            if ctrl.list_pending().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // 3rd request exceeds max_pending=2 -> auto-forwards immediately without blocking
        let third = tokio::time::timeout(
            Duration::from_millis(40),
            ctrl.maybe_pause(
                InterceptPhase::Request,
                "GET",
                "lab.local",
                "/3",
                None,
                &BTreeMap::new(),
                b"",
            ),
        )
        .await?;
        assert_eq!(third, InterceptResolution::Forward);
        assert_eq!(ctrl.list_pending().len(), 2);

        // Both paused requests auto-forward cleanly when pause_timeout elapses
        assert_eq!(t1.await?, InterceptResolution::Forward);
        assert_eq!(t2.await?, InterceptResolution::Forward);
        assert!(ctrl.list_pending().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn disable_vs_maybe_pause_race_never_deadlocks() -> Result<(), Box<dyn std::error::Error>>
    {
        let ctrl = InterceptController::new(EventBus::new()).with_max_pending(256);

        for _ in 0..40 {
            ctrl.set_enabled(true);
            let mut handles = Vec::new();
            for i in 0..16 {
                let c = ctrl.clone();
                handles.push(tokio::spawn(async move {
                    c.maybe_pause(
                        InterceptPhase::Request,
                        "GET",
                        "race.local",
                        &format!("/item/{i}"),
                        None,
                        &BTreeMap::new(),
                        b"",
                    )
                    .await
                }));
            }
            tokio::task::yield_now().await;
            ctrl.set_enabled(false);

            for h in handles {
                let res = tokio::time::timeout(Duration::from_millis(250), h).await??;
                assert_eq!(res, InterceptResolution::Forward);
            }
            assert!(ctrl.list_pending().is_empty());
        }
        Ok(())
    }
}

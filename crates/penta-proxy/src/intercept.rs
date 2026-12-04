//! Interactive HTTP request/response breakpoint & intercept queue.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use penta_core::{Actor, EventBus, EventKind};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::oneshot;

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

struct PendingEntry {
    snapshot: PendingIntercept,
    tx: oneshot::Sender<InterceptResolution>,
}

/// Thread-safe live breakpoint controller attached to `RunningProxy`.
#[derive(Clone)]
pub struct InterceptController {
    enabled: Arc<AtomicBool>,
    next_id: Arc<AtomicU64>,
    filter: Arc<Mutex<InterceptFilter>>,
    pending: Arc<Mutex<BTreeMap<u64, PendingEntry>>>,
    bus: EventBus,
}

impl std::fmt::Debug for InterceptController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterceptController")
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl InterceptController {
    #[must_use]
    pub fn new(bus: EventBus) -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(false)),
            next_id: Arc::new(AtomicU64::new(1)),
            filter: Arc::new(Mutex::new(InterceptFilter::default())),
            pending: Arc::new(Mutex::new(BTreeMap::new())),
            bus,
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Enable or disable interactive intercept. Disabling automatically forwards all paused items
    /// so in-flight connections never deadlock.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            let drained: Vec<(u64, PendingEntry)> = {
                let mut map = self
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let keys: Vec<u64> = map.keys().copied().collect();
                keys.into_iter()
                    .filter_map(|k| map.remove(&k).map(|v| (k, v)))
                    .collect()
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
    }

    pub fn set_filter(&self, filter: InterceptFilter) {
        *self
            .filter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = filter;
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
        if !self.is_enabled() {
            return InterceptResolution::Forward;
        }
        let filter = self
            .filter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if phase == InterceptPhase::Response && !filter.intercept_responses {
            return InterceptResolution::Forward;
        }
        if let Some(m) = &filter.method
            && !m.eq_ignore_ascii_case(method)
        {
            return InterceptResolution::Forward;
        }
        if let Some(re_str) = &filter.host_regex
            && !re_str.is_empty()
            && Regex::new(re_str).is_ok_and(|re| !re.is_match(host))
        {
            return InterceptResolution::Forward;
        }
        if let Some(re_str) = &filter.path_regex
            && !re_str.is_empty()
            && Regex::new(re_str).is_ok_and(|re| !re.is_match(path))
        {
            return InterceptResolution::Forward;
        }

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let snapshot = PendingIntercept {
            id,
            phase,
            method: method.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            status_code,
            headers: headers.clone(),
            body_utf8: String::from_utf8_lossy(body).into_owned(),
        };
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                id,
                PendingEntry {
                    snapshot: snapshot.clone(),
                    tx,
                },
            );
        self.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficInterceptPaused,
            format!("Intercept #{id} paused {phase:?}: {method} {host}{path}"),
            json!({
                "intercept_id": id,
                "phase": phase,
                "method": method,
                "host": host,
                "path": path,
            }),
        );

        rx.await.unwrap_or(InterceptResolution::Forward)
    }
}

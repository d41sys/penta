//! Typed asynchronous Event Bus connecting terminal, proxy, plugins, LLM, and Mentor Lens.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

/// Default maximum number of events retained in the in-memory ring buffer.
pub const DEFAULT_HISTORY_CAPACITY: usize = 4_096;

/// Operating modes supported inside a Penta workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatingMode {
    ManualCopilot,
    GuidedLearn,
    Autonomous,
    AcpAgent,
}

/// Who initiated an event on the Workspace Runtime event bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    Operator,
    Agent,
    Plugin,
    System,
}

/// Core workspace event taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    TerminalCommandStarted,
    TerminalCommandFinished,
    /// A live proxy exchange went upstream or is held at Intercept; its History row is pending.
    TrafficExchangeStarted,
    /// An exchange finished with a response (or was dropped at Intercept). Fires once per row.
    TrafficExchangeCaptured,
    /// A pending exchange ended without a response (upstream error, client gone).
    TrafficExchangeFailed,
    TrafficInterceptPaused,
    TrafficInterceptResolved,
    TrafficRewritten,
    WebSocketFrameCaptured,
    AssetDiscovered,
    AssetUpdated,
    PluginSuggested,
    PluginInstalled,
    PluginExecuted,
    ApprovalRequested,
    ApprovalResolved,
    FindingCandidate,
    FindingVerified,
    /// An independent reviewer gave a verdict on a candidate finding.
    FindingReviewed,
    MentorExplanationReady,
    AgentToolInvoked,
    /// A tool result held instruction-like content; the run is tainted.
    PromptInjectionDetected,
    AgentTurnCompleted,
    SecretLeakDetected,
    SecretBindingAllowed,
    SecretBindingBlocked,
    HoneytokenTriggered,
    WorkflowStarted,
    WorkflowNodeCompleted,
    WorkflowPausedForApproval,
    WorkflowCompleted,
    WorkflowCleanupFinished,
    BaselineDeltaDetected,
}

/// Typed event published across terminal, proxy, plugins, LLM, and Mentor Lens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEvent {
    pub id: u64,
    pub timestamp_ms: u64,
    pub actor: Actor,
    pub kind: EventKind,
    pub summary: String,
    pub payload: Value,
}

#[derive(Debug)]
struct EventHistory {
    next_id: u64,
    capacity: usize,
    entries: VecDeque<WorkspaceEvent>,
}

/// In-process async broadcast Event Bus with a bounded in-memory ring buffer snapshot.
#[derive(Debug, Clone)]
pub struct EventBus {
    tx: broadcast::Sender<WorkspaceEvent>,
    history: Arc<Mutex<EventHistory>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    #[must_use]
    pub fn new() -> Self {
        Self::with_history_capacity(DEFAULT_HISTORY_CAPACITY)
    }

    #[must_use]
    pub fn with_history_capacity(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            tx,
            history: Arc::new(Mutex::new(EventHistory {
                next_id: 1,
                capacity,
                entries: VecDeque::with_capacity(capacity.min(DEFAULT_HISTORY_CAPACITY)),
            })),
        }
    }

    pub fn publish(
        &self,
        actor: Actor,
        kind: EventKind,
        summary: impl Into<String>,
    ) -> WorkspaceEvent {
        self.publish_with_payload(actor, kind, summary, Value::Null)
    }

    pub fn publish_with_payload(
        &self,
        actor: Actor,
        kind: EventKind,
        summary: impl Into<String>,
        payload: Value,
    ) -> WorkspaceEvent {
        let mut guard = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let event = WorkspaceEvent {
            id,
            timestamp_ms,
            actor,
            kind,
            summary: summary.into(),
            payload,
        };
        if guard.capacity > 0 {
            while guard.entries.len() >= guard.capacity {
                guard.entries.pop_front();
            }
            guard.entries.push_back(event.clone());
        }
        drop(guard);
        let _ = self.tx.send(event.clone());
        event
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<WorkspaceEvent> {
        self.tx.subscribe()
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<WorkspaceEvent> {
        self.history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_ring_buffer_bounds_memory_and_preserves_monotonic_ids() {
        let bus = EventBus::with_history_capacity(4);
        for idx in 1..=10_u64 {
            let ev = bus.publish(
                Actor::System,
                EventKind::AssetDiscovered,
                format!("event-{idx}"),
            );
            assert_eq!(ev.id, idx);
        }

        let snap = bus.snapshot();
        assert_eq!(snap.len(), 4);
        let ids: Vec<u64> = snap.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![7, 8, 9, 10]);

        let next = bus.publish(Actor::Operator, EventKind::FindingVerified, "event-11");
        assert_eq!(next.id, 11);
        let snap2 = bus.snapshot();
        let ids2: Vec<u64> = snap2.iter().map(|e| e.id).collect();
        assert_eq!(ids2, vec![8, 9, 10, 11]);
    }

    #[test]
    fn zero_capacity_ring_keeps_empty_snapshot_and_monotonic_ids() {
        let bus = EventBus::with_history_capacity(0);
        let e1 = bus.publish(Actor::Agent, EventKind::AgentToolInvoked, "t1");
        let e2 = bus.publish(Actor::Agent, EventKind::AgentTurnCompleted, "t2");
        assert_eq!(e1.id, 1);
        assert_eq!(e2.id, 2);
        assert!(bus.snapshot().is_empty());
    }

    #[tokio::test]
    async fn subscribers_receive_broadcast_events_with_payloads()
    -> Result<(), Box<dyn std::error::Error>> {
        let bus = EventBus::new();
        let mut rx = bus.subscribe();
        let sent = bus.publish_with_payload(
            Actor::Plugin,
            EventKind::PluginExecuted,
            "ran nuclei",
            serde_json::json!({ "findings": 2 }),
        );
        let recv = rx.recv().await?;
        assert_eq!(recv, sent);
        assert_eq!(recv.payload["findings"], 2);
        Ok(())
    }
}

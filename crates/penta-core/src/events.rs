//! Typed asynchronous Event Bus connecting terminal, proxy, plugins, LLM, and Mentor Lens.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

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

/// Core event taxonomy matching `docs/ARCHITECTURE.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    TerminalCommandStarted,
    TerminalCommandFinished,
    TrafficExchangeCaptured,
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
    MentorExplanationReady,
    AgentToolInvoked,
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

/// In-process async broadcast Event Bus with an in-memory ring snapshot.
#[derive(Debug, Clone)]
pub struct EventBus {
    tx: broadcast::Sender<WorkspaceEvent>,
    history: Arc<Mutex<Vec<WorkspaceEvent>>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            tx,
            history: Arc::new(Mutex::new(Vec::new())),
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
        let id = (guard.len() as u64) + 1;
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
        guard.push(event.clone());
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
            .clone()
    }
}

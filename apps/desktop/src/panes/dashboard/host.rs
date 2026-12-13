//! Async host operations for the Dashboard (Analytics & Logs) pane.

use penta_core::{
    CommandAuditRecord, LlmTurnRecord, RsiLessonRecord, TaskGoalRecord, WorkspaceEvent,
};

use super::model::{WorkspaceAnalytics, compute_workspace_analytics};
use crate::host::Host;

/// Full workspace analytics and logs snapshot loaded in one background pass.
#[derive(Clone, Debug, Default)]
pub struct DashboardSnapshot {
    pub analytics: WorkspaceAnalytics,
    pub telemetry: Vec<LlmTurnRecord>,
    pub audits: Vec<CommandAuditRecord>,
    pub events: Vec<WorkspaceEvent>,
    pub goals: Vec<TaskGoalRecord>,
    pub lessons: Vec<RsiLessonRecord>,
}

impl Host {
    /// Load workspace analytics, LLM turns, command audits, event bus snapshot, task goals,
    /// and RSI lessons on a blocking worker thread.
    pub fn dashboard_load(
        &self,
    ) -> impl Future<Output = Result<DashboardSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let analytics = compute_workspace_analytics(&store);
                let telemetry = store
                    .list_all_llm_turns(500)
                    .map_err(|e| format!("list LLM turns: {e}"))?;
                let audits = store
                    .list_command_audits(500)
                    .map_err(|e| format!("list command audits: {e}"))?;
                let mut events = bus.snapshot();
                events.reverse();
                let goals = store
                    .list_task_goals()
                    .map_err(|e| format!("list task goals: {e}"))?;
                let lessons = store
                    .list_rsi_lessons()
                    .map_err(|e| format!("list RSI lessons: {e}"))?;
                Ok(DashboardSnapshot {
                    analytics,
                    telemetry,
                    audits,
                    events,
                    goals,
                    lessons,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Persist a new or updated [`TaskGoalRecord`].
    pub fn dashboard_upsert_goal(
        &self,
        goal: TaskGoalRecord,
    ) -> impl Future<Output = Result<TaskGoalRecord, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_task_goal(&goal)
                    .map_err(|e| format!("save task goal: {e}"))?;
                Ok(goal)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Persist a new or updated [`RsiLessonRecord`].
    pub fn dashboard_upsert_lesson(
        &self,
        lesson: RsiLessonRecord,
    ) -> impl Future<Output = Result<RsiLessonRecord, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_rsi_lesson(&lesson)
                    .map_err(|e| format!("save RSI lesson: {e}"))?;
                Ok(lesson)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

//! Named workspace sessions, atomic persistence, cross-session pane discovery,
//! and startup/closing lifecycle preferences.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::store::WorkspaceStore;

/// Workspace KV key for persisted workspace sessions.
pub const WORKSPACE_SESSIONS_KV: &str = "workspace_sessions_v1";
/// Workspace KV key for persisted session lifecycle preferences.
pub const SESSION_LIFECYCLE_KV: &str = "session_lifecycle_prefs_v1";
/// Hard cap on saved named sessions per workspace.
pub const MAX_WORKSPACE_SESSIONS: usize = 64;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SessionError {
    #[error("session name cannot be blank")]
    BlankName,
    #[error("session `{0}` was not found")]
    NotFound(String),
    #[error("at most {MAX_WORKSPACE_SESSIONS} sessions may exist in a workspace")]
    LimitReached,
    #[error("storage error: {0}")]
    Storage(String),
}

/// Behavior when clicking a tab belonging to a different workspace session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossSessionClick {
    #[default]
    SwitchSession,
    MoveHere,
    Ask,
}

impl CrossSessionClick {
    pub const ALL: [CrossSessionClick; 3] = [
        CrossSessionClick::SwitchSession,
        CrossSessionClick::MoveHere,
        CrossSessionClick::Ask,
    ];

    pub fn label(self) -> &'static str {
        match self {
            CrossSessionClick::SwitchSession => "Switch",
            CrossSessionClick::MoveHere => "Move here",
            CrossSessionClick::Ask => "Ask",
        }
    }
}

/// Lifecycle settings governing workspace session persistence, closing, and reconnect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionLifecyclePrefs {
    pub restore_on_launch: bool,
    pub close_empty_sessions: bool,
    pub confirm_before_closing_running: bool,
    pub keep_sessions_alive_in_background: bool,
    pub start_at_login: bool,
    pub show_tray_icon: bool,
    pub reconnect_remote_hosts_on_launch: bool,
    pub cross_session_tab_click: CrossSessionClick,
}

impl Default for SessionLifecyclePrefs {
    fn default() -> SessionLifecyclePrefs {
        SessionLifecyclePrefs {
            restore_on_launch: true,
            close_empty_sessions: false,
            confirm_before_closing_running: true,
            keep_sessions_alive_in_background: false,
            start_at_login: false,
            show_tray_icon: true,
            reconnect_remote_hosts_on_launch: true,
            cross_session_tab_click: CrossSessionClick::SwitchSession,
        }
    }
}

/// Metadata for a single pane recorded inside a session tab (never stores secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPaneRecord {
    pub pane_id: String,
    pub title: String,
    pub kind: String,
    pub cwd: Option<String>,
    pub running_command: Option<String>,
}

/// One tab inside a workspace session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionTabRecord {
    pub id: String,
    pub title: String,
    pub color_tag: Option<String>,
    pub panes: Vec<SessionPaneRecord>,
    pub split_ratios: Vec<f32>,
    pub cwd: Option<String>,
}

/// A named workspace session holding tabs, split metadata, parked panes, and optional host binding.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceSession {
    pub id: String,
    pub name: String,
    pub host_id: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub tabs: Vec<SessionTabRecord>,
    pub active_tab: usize,
    pub parked_panes: Vec<String>,
    pub pinned: bool,
}

/// Search hit returned by cross-session pane discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPaneHit {
    pub session_id: String,
    pub session_name: String,
    pub tab_title: String,
    pub pane_id: String,
    pub pane_title: String,
    pub pane_kind: String,
    pub cwd: Option<String>,
}

/// Collection of workspace sessions with active pointer and atomic KV persistence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionManager {
    pub sessions: Vec<WorkspaceSession>,
    pub active_session_id: String,
    next_seq: u64,
}

impl Default for SessionManager {
    fn default() -> SessionManager {
        let default_session = WorkspaceSession {
            id: "session-1".to_string(),
            name: "Main".to_string(),
            host_id: None,
            created_at_ms: 0,
            updated_at_ms: 0,
            tabs: vec![SessionTabRecord {
                id: "tab-1".to_string(),
                title: "HTTP History".to_string(),
                color_tag: None,
                panes: vec![SessionPaneRecord {
                    pane_id: "history".to_string(),
                    title: "HTTP History".to_string(),
                    kind: "history".to_string(),
                    cwd: None,
                    running_command: None,
                }],
                split_ratios: Vec::new(),
                cwd: None,
            }],
            active_tab: 0,
            parked_panes: Vec::new(),
            pinned: true,
        };
        SessionManager {
            active_session_id: default_session.id.clone(),
            sessions: vec![default_session],
            next_seq: 2,
        }
    }
}

impl SessionManager {
    pub fn load(store: &WorkspaceStore) -> Result<SessionManager, SessionError> {
        let mgr: SessionManager = match store
            .get_kv(WORKSPACE_SESSIONS_KV)
            .map_err(|e| SessionError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| SessionError::Storage(format!("corrupt sessions JSON: {e}")))?,
            None => SessionManager::default(),
        };
        Ok(mgr.ensure_non_empty())
    }

    pub fn save(&self, store: &WorkspaceStore, now_ms: i64) -> Result<(), SessionError> {
        let raw = serde_json::to_string(self).map_err(|e| SessionError::Storage(e.to_string()))?;
        store
            .set_kv(WORKSPACE_SESSIONS_KV, &raw, now_ms)
            .map_err(|e| SessionError::Storage(e.to_string()))
    }

    pub fn load_prefs(store: &WorkspaceStore) -> Result<SessionLifecyclePrefs, SessionError> {
        match store
            .get_kv(SESSION_LIFECYCLE_KV)
            .map_err(|e| SessionError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| SessionError::Storage(format!("corrupt session prefs JSON: {e}"))),
            None => Ok(SessionLifecyclePrefs::default()),
        }
    }

    pub fn save_prefs(
        store: &WorkspaceStore,
        prefs: &SessionLifecyclePrefs,
        now_ms: i64,
    ) -> Result<(), SessionError> {
        let raw = serde_json::to_string(prefs).map_err(|e| SessionError::Storage(e.to_string()))?;
        store
            .set_kv(SESSION_LIFECYCLE_KV, &raw, now_ms)
            .map_err(|e| SessionError::Storage(e.to_string()))
    }

    fn ensure_non_empty(mut self) -> SessionManager {
        if self.sessions.is_empty() {
            return SessionManager::default();
        }
        if !self.sessions.iter().any(|s| s.id == self.active_session_id)
            && let Some(first) = self.sessions.first()
        {
            self.active_session_id = first.id.clone();
        }
        self
    }

    pub fn create(
        &mut self,
        name: &str,
        host_id: Option<String>,
        now_ms: i64,
    ) -> Result<&WorkspaceSession, SessionError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(SessionError::BlankName);
        }
        if self.sessions.len() >= MAX_WORKSPACE_SESSIONS {
            return Err(SessionError::LimitReached);
        }
        let id = format!("session-{}", self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        let session = WorkspaceSession {
            id: id.clone(),
            name: trimmed.to_string(),
            host_id,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            tabs: vec![SessionTabRecord {
                id: format!("{id}-tab-1"),
                title: "HTTP History".to_string(),
                color_tag: None,
                panes: vec![SessionPaneRecord {
                    pane_id: "history".to_string(),
                    title: "HTTP History".to_string(),
                    kind: "history".to_string(),
                    cwd: None,
                    running_command: None,
                }],
                split_ratios: Vec::new(),
                cwd: None,
            }],
            active_tab: 0,
            parked_panes: Vec::new(),
            pinned: false,
        };
        self.active_session_id = id;
        self.sessions.push(session);
        self.sessions
            .last()
            .ok_or_else(|| SessionError::NotFound("new session".to_string()))
    }

    pub fn rename(&mut self, id: &str, new_name: &str, now_ms: i64) -> Result<(), SessionError> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return Err(SessionError::BlankName);
        }
        let session = self
            .sessions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| SessionError::NotFound(id.to_string()))?;
        session.name = trimmed.to_string();
        session.updated_at_ms = now_ms;
        Ok(())
    }

    pub fn duplicate(&mut self, id: &str, now_ms: i64) -> Result<String, SessionError> {
        if self.sessions.len() >= MAX_WORKSPACE_SESSIONS {
            return Err(SessionError::LimitReached);
        }
        let mut cloned = self
            .sessions
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .ok_or_else(|| SessionError::NotFound(id.to_string()))?;
        let new_id = format!("session-{}", self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        cloned.id = new_id.clone();
        cloned.name = format!("{} (copy)", cloned.name);
        cloned.created_at_ms = now_ms;
        cloned.updated_at_ms = now_ms;
        cloned.pinned = false;
        self.sessions.push(cloned);
        Ok(new_id)
    }

    pub fn switch_active(&mut self, id: &str) -> Result<(), SessionError> {
        if !self.sessions.iter().any(|s| s.id == id) {
            return Err(SessionError::NotFound(id.to_string()));
        }
        self.active_session_id = id.to_string();
        Ok(())
    }

    /// Delete session `id`. If it was the last remaining session, resets to a clean default session.
    pub fn delete(&mut self, id: &str) -> Result<(), SessionError> {
        let before = self.sessions.len();
        self.sessions.retain(|s| s.id != id);
        if self.sessions.len() == before {
            return Err(SessionError::NotFound(id.to_string()));
        }
        if self.sessions.is_empty() {
            let fresh = SessionManager::default();
            self.sessions = fresh.sessions;
            self.active_session_id = fresh.active_session_id;
        } else if self.active_session_id == id
            && let Some(first) = self.sessions.first()
        {
            self.active_session_id = first.id.clone();
        }
        Ok(())
    }

    /// Clear dangling host bindings when a remote host profile is forgotten.
    pub fn clear_host_references(&mut self, host_id: &str) {
        for s in &mut self.sessions {
            if s.host_id.as_deref() == Some(host_id) {
                s.host_id = None;
            }
        }
    }

    /// Search panes across all sessions by title, kind, directory, or command.
    pub fn find_panes_across_sessions(&self, query: &str) -> Vec<SessionPaneHit> {
        let needle = query.trim().to_lowercase();
        let mut hits = Vec::new();
        for session in &self.sessions {
            for tab in &session.tabs {
                for pane in &tab.panes {
                    let hay = format!(
                        "{} {} {} {} {} {}",
                        session.name,
                        tab.title,
                        pane.title,
                        pane.kind,
                        pane.cwd.as_deref().unwrap_or(""),
                        pane.running_command.as_deref().unwrap_or("")
                    )
                    .to_lowercase();
                    if needle.is_empty() || hay.contains(&needle) {
                        hits.push(SessionPaneHit {
                            session_id: session.id.clone(),
                            session_name: session.name.clone(),
                            tab_title: tab.title.clone(),
                            pane_id: pane.pane_id.clone(),
                            pane_title: pane.title.clone(),
                            pane_kind: pane.kind.clone(),
                            cwd: pane.cwd.clone(),
                        });
                    }
                }
            }
        }
        hits
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn session_crud_last_guard_and_cross_session_search() {
        let mut mgr = SessionManager::default();
        assert_eq!(mgr.sessions.len(), 1);
        assert!(matches!(
            mgr.create("   ", None, 10),
            Err(SessionError::BlankName)
        ));

        let s2_id = mgr
            .create("API Recon", Some("host-1".to_string()), 20)
            .unwrap()
            .id
            .clone();
        mgr.sessions[1].tabs[0].panes.push(SessionPaneRecord {
            pane_id: "terminal".to_string(),
            title: "Terminal".to_string(),
            kind: "terminal".to_string(),
            cwd: Some("/srv/api".to_string()),
            running_command: Some("cargo test".to_string()),
        });

        let hits = mgr.find_panes_across_sessions("cargo");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].session_id, s2_id);

        mgr.rename(&s2_id, "API Engagement", 30).unwrap();
        assert_eq!(mgr.sessions[1].name, "API Engagement");

        let dup_id = mgr.duplicate(&s2_id, 40).unwrap();
        assert_eq!(mgr.sessions.len(), 3);

        mgr.clear_host_references("host-1");
        assert!(mgr.sessions.iter().all(|s| s.host_id.is_none()));

        mgr.delete(&dup_id).unwrap();
        mgr.delete(&s2_id).unwrap();
        mgr.delete("session-1").unwrap();
        // Deleting the last session recreates a clean default session.
        assert_eq!(mgr.sessions.len(), 1);
    }

    #[test]
    fn sessions_and_lifecycle_prefs_round_trip_in_store() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut mgr = SessionManager::default();
        mgr.create("Mobile Lab", None, 100).unwrap();
        mgr.save(&store, 100).unwrap();

        let loaded = SessionManager::load(&store).unwrap();
        assert_eq!(loaded.sessions.len(), 2);
        assert_eq!(loaded.sessions[1].name, "Mobile Lab");

        let prefs = SessionLifecyclePrefs {
            close_empty_sessions: true,
            cross_session_tab_click: CrossSessionClick::MoveHere,
            ..SessionLifecyclePrefs::default()
        };
        SessionManager::save_prefs(&store, &prefs, 200).unwrap();
        assert_eq!(SessionManager::load_prefs(&store).unwrap(), prefs);
    }
}

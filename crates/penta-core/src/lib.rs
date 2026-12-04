//! Core domain models, workspace initialization, and typed event bus for Penta.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Operating modes supported inside a Penta workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatingMode {
    ManualCopilot,
    GuidedLearn,
    Autonomous,
    AcpAgent,
}

/// Who initiated an event on the Workspace Runtime event bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    Operator,
    Agent,
    Plugin,
    System,
}

/// Typed event published across terminal, proxy, plugins, LLM, and Mentor Lens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceEvent {
    pub id: u64,
    pub timestamp_ms: u128,
    pub actor: Actor,
    pub kind: EventKind,
    pub summary: String,
}

/// Core event taxonomy matching docs/ARCHITECTURE.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    TerminalCommandStarted,
    TerminalCommandFinished,
    TrafficExchangeCaptured,
    AssetDiscovered,
    PluginSuggested,
    PluginInstalled,
    PluginExecuted,
    ApprovalRequested,
    ApprovalResolved,
    FindingCandidate,
    FindingVerified,
    MentorExplanationReady,
}

/// Minimal in-process event bus keeping manual terminal, plugins, LLM, and Mentor synchronized.
#[derive(Debug, Default, Clone)]
pub struct EventBus {
    events: Arc<Mutex<Vec<WorkspaceEvent>>>,
}

impl EventBus {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn publish(
        &self,
        actor: Actor,
        kind: EventKind,
        summary: impl Into<String>,
    ) -> WorkspaceEvent {
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = (guard.len() as u64) + 1;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let event = WorkspaceEvent {
            id,
            timestamp_ms,
            actor,
            kind,
            summary: summary.into(),
        };
        guard.push(event.clone());
        event
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<WorkspaceEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Portable engagement folder layout (`penta.yaml`, `blobs/`, `findings/`, `plugins/`, `notes.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLayout {
    pub root: PathBuf,
    pub config_file: PathBuf,
    pub notes_file: PathBuf,
    pub blobs_dir: PathBuf,
    pub findings_dir: PathBuf,
    pub plugins_dir: PathBuf,
}

/// Initialize a portable, zero-bloat Penta engagement workspace on disk.
pub fn init_workspace(
    root: &Path,
    name: &str,
    scope_hosts: &[String],
) -> io::Result<WorkspaceLayout> {
    let blobs_dir = root.join("blobs");
    let findings_dir = root.join("findings");
    let plugins_dir = root.join("plugins");
    let config_file = root.join("penta.yaml");
    let notes_file = root.join("notes.md");

    fs::create_dir_all(&blobs_dir)?;
    fs::create_dir_all(&findings_dir)?;
    fs::create_dir_all(&plugins_dir)?;

    if !config_file.exists() {
        let mut scope_yaml = String::new();
        if scope_hosts.is_empty() {
            scope_yaml
                .push_str("  allow: [] # Fail-closed: add authorized targets before running\n");
        } else {
            scope_yaml.push_str("  allow:\n");
            for host in scope_hosts {
                scope_yaml.push_str(&format!("    - \"{host}\"\n"));
            }
        }
        let manifest = format!(
            "apiVersion: penta/v1\nname: \"{name}\"\nmode: guided_learn\nscope:\n{scope_yaml}plugins: [] # Zero bloat: install only what this engagement needs\n"
        );
        fs::write(&config_file, manifest)?;
    }

    if !notes_file.exists() {
        let notes = format!(
            "# {name} — Engagement Notes\n\n## Scope\n\n- Target hosts configured in `penta.yaml`.\n\n## Observations\n\n- (Capture manual terminal observations, interesting headers, and hypotheses here.)\n"
        );
        fs::write(&notes_file, notes)?;
    }

    Ok(WorkspaceLayout {
        root: root.to_path_buf(),
        config_file,
        notes_file,
        blobs_dir,
        findings_dir,
        plugins_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_bus_assigns_monotonic_ids() {
        let bus = EventBus::new();
        let e1 = bus.publish(
            Actor::Operator,
            EventKind::TerminalCommandStarted,
            "curl -I http://127.0.0.1:3000",
        );
        let e2 = bus.publish(
            Actor::Agent,
            EventKind::MentorExplanationReady,
            "Explained HTTP response headers",
        );
        assert_eq!(e1.id, 1);
        assert_eq!(e2.id, 2);
        assert_eq!(bus.snapshot().len(), 2);
    }

    #[test]
    fn init_workspace_creates_portable_layout() -> io::Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "penta-core-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let layout = init_workspace(&tmp, "lab-01", &["127.0.0.1:3000".to_string()])?;
        assert!(layout.config_file.exists());
        assert!(layout.notes_file.exists());
        assert!(layout.blobs_dir.is_dir());
        assert!(layout.findings_dir.is_dir());
        assert!(layout.plugins_dir.is_dir());
        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }
}

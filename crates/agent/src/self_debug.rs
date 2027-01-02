//! Self-owned in-app Diagnostic & Debug Assistant:
//! - Workspace-confined Markdown memory (`MEMORY.md`, `USER.md`, `PROFILE.md`, `HEARTBEAT.md`, daily notes)
//! - Scheduled diagnostic health checks (`Once`, `Every`, `Daily`, `Weekdays`, `OnHeartbeat`)
//! - Read-only app introspection tools (`app_state`, `log_tail`, `perf_stats`, `workspace_health`)
//! - Reversible layout-rearrangement intents paired with pre-mutation snapshot undo.

use std::path::Path;

use domain::{AppLogEntry, LogRedactor, PerfSummary, WorkspaceStore};
use policy::{FsConfinementError, WorkspaceRoot};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Workspace KV key for persisted Diagnostic Assistant preferences.
pub const DIAGNOSTIC_ASSISTANT_PREFS_KV: &str = "diagnostic_assistant_prefs_v1";
/// Workspace KV key for persisted scheduled diagnostic checks.
pub const DIAGNOSTIC_SCHEDULE_KV: &str = "diagnostic_schedule_v1";
/// Relative directory inside the workspace where assistant memory files live.
pub const ASSISTANT_MEMORY_DIR: &str = ".penta-assistant";
pub const HEARTBEAT_INTERVAL_RANGE_MINS: (u16, u16) = (5, 1_440);
pub const MAX_SCHEDULED_TASKS: usize = 64;
pub const MAX_TASK_RUN_HISTORY: usize = 20;
pub const MAX_SEARCH_MATCHES: usize = 40;
/// Built-in non-deletable heartbeat task ID.
pub const HEARTBEAT_TASK_ID: &str = "heartbeat";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SelfDebugError {
    #[error("invalid memory file or path `{0}`")]
    InvalidMemoryPath(String),
    #[error("memory text cannot be empty")]
    EmptyContent,
    #[error("built-in heartbeat task cannot be removed")]
    HeartbeatCannotBeRemoved,
    #[error("task ID `{0}` is reserved")]
    ReservedTaskId(String),
    #[error("at most {MAX_SCHEDULED_TASKS} scheduled tasks may exist")]
    TooManyTasks,
    #[error("invalid schedule parameters: {0}")]
    InvalidSchedule(String),
    #[error("task `{0}` was not found")]
    TaskNotFound(String),
    #[error("confinement or I/O error: {0}")]
    Io(String),
    #[error("storage error: {0}")]
    Storage(String),
}

/// Named workspace memory file readable and writable by the Diagnostic Assistant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryFile {
    Memory,
    User,
    Profile,
    Heartbeat,
    Daily(String),
}

impl MemoryFile {
    pub fn rel_path(&self) -> Result<String, SelfDebugError> {
        match self {
            MemoryFile::Memory => Ok("MEMORY.md".to_string()),
            MemoryFile::User => Ok("USER.md".to_string()),
            MemoryFile::Profile => Ok("PROFILE.md".to_string()),
            MemoryFile::Heartbeat => Ok("HEARTBEAT.md".to_string()),
            MemoryFile::Daily(date) => {
                if !is_valid_iso_date(date) {
                    return Err(SelfDebugError::InvalidMemoryPath(date.clone()));
                }
                Ok(format!("memory/{date}.md"))
            }
        }
    }
}

fn is_valid_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    #[default]
    Append,
    Replace,
}

/// One search match inside the assistant's Markdown memory store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryMatch {
    pub file: String,
    pub line_number: usize,
    pub text: String,
}

/// Workspace-confined Markdown memory store backed by `policy::WorkspaceRoot`.
#[derive(Debug)]
pub struct AssistantMemoryStore {
    root: WorkspaceRoot,
}

impl AssistantMemoryStore {
    /// Open or create `<workspace_dir>/.penta-assistant` confined by `WorkspaceRoot`.
    pub fn open(workspace_dir: &Path) -> Result<AssistantMemoryStore, SelfDebugError> {
        let dir = workspace_dir.join(ASSISTANT_MEMORY_DIR);
        std::fs::create_dir_all(&dir).map_err(|e| SelfDebugError::Io(e.to_string()))?;
        let root = WorkspaceRoot::open(&dir).map_err(|e| SelfDebugError::Io(e.to_string()))?;
        Ok(AssistantMemoryStore { root })
    }

    fn validate_rel_memory_path(rel: &str) -> Result<String, SelfDebugError> {
        let trimmed = rel.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('/')
            || trimmed.contains("..")
            || trimmed.contains('\\')
            || !trimmed.ends_with(".md")
        {
            return Err(SelfDebugError::InvalidMemoryPath(rel.to_string()));
        }
        let allowed = matches!(
            trimmed,
            "MEMORY.md" | "USER.md" | "PROFILE.md" | "HEARTBEAT.md"
        ) || trimmed
            .strip_prefix("memory/")
            .and_then(|s| s.strip_suffix(".md"))
            .is_some_and(is_valid_iso_date);
        if !allowed {
            return Err(SelfDebugError::InvalidMemoryPath(rel.to_string()));
        }
        Ok(trimmed.to_string())
    }

    /// Read lines from a memory file (`start_line` is 1-based, `max_lines` capped at 400).
    pub fn memory_get(
        &self,
        rel_path: &str,
        start_line: usize,
        max_lines: usize,
    ) -> Result<String, SelfDebugError> {
        let clean = Self::validate_rel_memory_path(rel_path)?;
        let raw = self
            .root
            .read_to_string(&clean)
            .map_err(|e| SelfDebugError::Io(e.to_string()))?;
        let start = start_line.max(1);
        let take = max_lines.clamp(1, 400);
        let mut out = String::new();
        for (idx, line) in raw.lines().enumerate().skip(start - 1).take(take) {
            out.push_str(&format!("{}: {}\n", idx + 1, line));
        }
        Ok(out)
    }

    /// Append or replace content in a named memory file (secret-scrubbed before persistence).
    pub fn memory_write(
        &self,
        file: &MemoryFile,
        mode: WriteMode,
        content: &str,
    ) -> Result<String, SelfDebugError> {
        if content.trim().is_empty() {
            return Err(SelfDebugError::EmptyContent);
        }
        let rel = file.rel_path()?;
        let scrubbed = LogRedactor::scrub(content);
        let next = match mode {
            WriteMode::Replace => scrubbed,
            WriteMode::Append => {
                // Only a missing file is empty: one that cannot be read is not written over.
                let mut existing = match self.root.read_to_string(&rel) {
                    Ok(text) => text,
                    Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                        String::new()
                    }
                    Err(e) => return Err(SelfDebugError::Io(e.to_string())),
                };
                if !existing.is_empty() && !existing.ends_with('\n') {
                    existing.push('\n');
                }
                existing.push_str(&scrubbed);
                if !existing.ends_with('\n') {
                    existing.push('\n');
                }
                existing
            }
        };
        self.root
            .write_bytes(&rel, next.as_bytes())
            .map_err(|e| SelfDebugError::Io(e.to_string()))?;
        Ok(rel)
    }

    /// Search across core Markdown files and daily notes (newest first) for lines containing all query words.
    pub fn memory_search(&self, query: &str, limit: usize) -> Vec<MemoryMatch> {
        let terms: Vec<String> = query
            .split_whitespace()
            .map(|w| w.to_ascii_lowercase())
            .collect();
        if terms.is_empty() {
            return Vec::new();
        }
        let cap = limit.clamp(1, MAX_SEARCH_MATCHES);
        let mut files = vec![
            "MEMORY.md".to_string(),
            "USER.md".to_string(),
            "PROFILE.md".to_string(),
            "HEARTBEAT.md".to_string(),
        ];
        if let Ok(entries) = self.root.read_dir(Some(Path::new("memory")), 256) {
            let mut dailies: Vec<String> = entries
                .into_iter()
                .filter(|e| e.name.ends_with(".md"))
                .map(|e| format!("memory/{}", e.name))
                .collect();
            dailies.sort();
            dailies.reverse();
            files.extend(dailies);
        }
        let mut hits = Vec::new();
        for rel in files {
            let Ok(text) = self.root.read_to_string(&rel) else {
                continue;
            };
            for (idx, line) in text.lines().enumerate() {
                let low = line.to_ascii_lowercase();
                if terms.iter().all(|t| low.contains(t.as_str())) {
                    hits.push(MemoryMatch {
                        file: rel.clone(),
                        line_number: idx + 1,
                        text: line.to_string(),
                    });
                    if hits.len() >= cap {
                        return hits;
                    }
                }
            }
        }
        hits
    }

    /// Count how many memory files currently exist in the assistant workspace.
    pub fn file_count(&self) -> usize {
        let mut n = 0usize;
        for f in ["MEMORY.md", "USER.md", "PROFILE.md", "HEARTBEAT.md"] {
            if self.root.read_to_string(f).is_ok() {
                n += 1;
            }
        }
        if let Ok(entries) = self.root.read_dir(Some(Path::new("memory")), 256) {
            n += entries.iter().filter(|e| e.name.ends_with(".md")).count();
        }
        n
    }
}

/// Trigger cadence for a scheduled diagnostic task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScheduleWhen {
    Once { epoch_ms: i64 },
    Every { interval_secs: u64 },
    Daily { hour: u8, minute: u8 },
    Weekdays { mask: u8, hour: u8, minute: u8 },
    OnHeartbeat,
}

impl ScheduleWhen {
    pub fn validate(&self) -> Result<(), SelfDebugError> {
        match self {
            ScheduleWhen::Once { epoch_ms } => {
                if *epoch_ms <= 0 {
                    return Err(SelfDebugError::InvalidSchedule(
                        "once timestamp must be positive".to_string(),
                    ));
                }
            }
            ScheduleWhen::Every { interval_secs } => {
                if *interval_secs < 60 {
                    return Err(SelfDebugError::InvalidSchedule(
                        "interval must be at least 60 seconds".to_string(),
                    ));
                }
            }
            ScheduleWhen::Daily { hour, minute } => {
                if *hour > 23 || *minute > 59 {
                    return Err(SelfDebugError::InvalidSchedule(
                        "daily time must be 00:00..23:59".to_string(),
                    ));
                }
            }
            ScheduleWhen::Weekdays { mask, hour, minute } => {
                if (*mask & 0x7f) == 0 || *hour > 23 || *minute > 59 {
                    return Err(SelfDebugError::InvalidSchedule(
                        "weekdays task requires at least one valid day and valid HH:MM".to_string(),
                    ));
                }
            }
            ScheduleWhen::OnHeartbeat => {}
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        match self {
            ScheduleWhen::Once { epoch_ms } => format!("Once @ {epoch_ms}"),
            ScheduleWhen::Every { interval_secs } => {
                if interval_secs % 60 == 0 {
                    format!("Every {}m", interval_secs / 60)
                } else {
                    format!("Every {interval_secs}s")
                }
            }
            ScheduleWhen::Daily { hour, minute } => format!("Daily {hour:02}:{minute:02}"),
            ScheduleWhen::Weekdays { hour, minute, .. } => {
                format!("Weekdays {hour:02}:{minute:02}")
            }
            ScheduleWhen::OnHeartbeat => "On heartbeat".to_string(),
        }
    }
}

/// Outcome of one scheduled diagnostic check run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRunRecord {
    pub ran_at_ms: i64,
    pub ok: bool,
    pub summary: String,
}

/// One scheduled diagnostic check task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticTask {
    pub id: String,
    pub title: String,
    pub prompt: String,
    pub when: ScheduleWhen,
    pub paused: bool,
    pub built_in: bool,
    #[serde(default)]
    pub recent_runs: Vec<TaskRunRecord>,
}

/// Schedule manager enforcing built-in heartbeat protection and bounded task/run counts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagnosticSchedule {
    pub tasks: Vec<DiagnosticTask>,
    next_seq: u64,
}

impl Default for DiagnosticSchedule {
    fn default() -> DiagnosticSchedule {
        DiagnosticSchedule {
            tasks: vec![DiagnosticTask {
                id: HEARTBEAT_TASK_ID.to_string(),
                title: "Workspace heartbeat check".to_string(),
                prompt:
                    "Review HEARTBEAT.md, recent application errors, and frame budget regressions."
                        .to_string(),
                when: ScheduleWhen::Every {
                    interval_secs: 3600,
                },
                paused: false,
                built_in: true,
                recent_runs: Vec::new(),
            }],
            next_seq: 1,
        }
    }
}

impl DiagnosticSchedule {
    pub fn load(store: &WorkspaceStore) -> Result<DiagnosticSchedule, SelfDebugError> {
        match store
            .get_kv(DIAGNOSTIC_SCHEDULE_KV)
            .map_err(|e| SelfDebugError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str::<DiagnosticSchedule>(&raw)
                .map(DiagnosticSchedule::ensure_heartbeat)
                .map_err(|e| SelfDebugError::Storage(format!("corrupt schedule JSON: {e}"))),
            None => Ok(DiagnosticSchedule::default()),
        }
    }

    pub fn save(&self, store: &WorkspaceStore, now_ms: i64) -> Result<(), SelfDebugError> {
        let raw =
            serde_json::to_string(self).map_err(|e| SelfDebugError::Storage(e.to_string()))?;
        store
            .set_kv(DIAGNOSTIC_SCHEDULE_KV, &raw, now_ms)
            .map_err(|e| SelfDebugError::Storage(e.to_string()))
    }

    fn ensure_heartbeat(mut self) -> DiagnosticSchedule {
        if !self.tasks.iter().any(|t| t.id == HEARTBEAT_TASK_ID) {
            let mut def = DiagnosticSchedule::default();
            if let Some(hb) = def.tasks.pop() {
                self.tasks.insert(0, hb);
            }
        }
        self
    }

    pub fn add_task(
        &mut self,
        title: &str,
        prompt: &str,
        when: ScheduleWhen,
    ) -> Result<&DiagnosticTask, SelfDebugError> {
        let clean_title = title.trim();
        let clean_prompt = prompt.trim();
        if clean_title.is_empty() || clean_prompt.is_empty() {
            return Err(SelfDebugError::InvalidSchedule(
                "title and prompt are required".to_string(),
            ));
        }
        if clean_title.eq_ignore_ascii_case(HEARTBEAT_TASK_ID) {
            return Err(SelfDebugError::ReservedTaskId(
                HEARTBEAT_TASK_ID.to_string(),
            ));
        }
        when.validate()?;
        if self.tasks.len() >= MAX_SCHEDULED_TASKS {
            return Err(SelfDebugError::TooManyTasks);
        }
        let id = format!("diag-{}", self.next_seq.max(1));
        self.next_seq = self.next_seq.max(1).saturating_add(1);
        self.tasks.push(DiagnosticTask {
            id,
            title: clean_title.to_string(),
            prompt: clean_prompt.to_string(),
            when,
            paused: false,
            built_in: false,
            recent_runs: Vec::new(),
        });
        self.tasks
            .last()
            .ok_or_else(|| SelfDebugError::TaskNotFound("new task".to_string()))
    }

    pub fn set_paused(&mut self, id: &str, paused: bool) -> Result<(), SelfDebugError> {
        let task = self
            .tasks
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| SelfDebugError::TaskNotFound(id.to_string()))?;
        task.paused = paused;
        Ok(())
    }

    pub fn delete_task(&mut self, id: &str) -> Result<(), SelfDebugError> {
        if id == HEARTBEAT_TASK_ID {
            return Err(SelfDebugError::HeartbeatCannotBeRemoved);
        }
        let before = self.tasks.len();
        self.tasks.retain(|t| t.id != id || t.built_in);
        if self.tasks.len() == before {
            return Err(SelfDebugError::TaskNotFound(id.to_string()));
        }
        Ok(())
    }

    pub fn record_run(
        &mut self,
        id: &str,
        ran_at_ms: i64,
        ok: bool,
        summary: impl Into<String>,
    ) -> Result<(), SelfDebugError> {
        let task = self
            .tasks
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| SelfDebugError::TaskNotFound(id.to_string()))?;
        task.recent_runs.push(TaskRunRecord {
            ran_at_ms,
            ok,
            summary: LogRedactor::scrub(&summary.into()),
        });
        if task.recent_runs.len() > MAX_TASK_RUN_HISTORY {
            let drain = task.recent_runs.len() - MAX_TASK_RUN_HISTORY;
            task.recent_runs.drain(0..drain);
        }
        Ok(())
    }
}

/// Persisted preferences for the Diagnostic Assistant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssistantPrefs {
    pub enabled: bool,
    pub model_override: String,
    pub heartbeat_interval_mins: u16,
    pub auto_capture_layout_undo: bool,
}

impl Default for AssistantPrefs {
    fn default() -> AssistantPrefs {
        AssistantPrefs {
            enabled: true,
            model_override: String::new(),
            heartbeat_interval_mins: 60,
            auto_capture_layout_undo: true,
        }
    }
}

impl AssistantPrefs {
    pub fn normalized(mut self) -> AssistantPrefs {
        self.heartbeat_interval_mins = self.heartbeat_interval_mins.clamp(
            HEARTBEAT_INTERVAL_RANGE_MINS.0,
            HEARTBEAT_INTERVAL_RANGE_MINS.1,
        );
        self
    }

    pub fn load(store: &WorkspaceStore) -> Result<AssistantPrefs, SelfDebugError> {
        match store
            .get_kv(DIAGNOSTIC_ASSISTANT_PREFS_KV)
            .map_err(|e| SelfDebugError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str::<AssistantPrefs>(&raw)
                .map(AssistantPrefs::normalized)
                .map_err(|e| SelfDebugError::Storage(format!("corrupt assistant prefs: {e}"))),
            None => Ok(AssistantPrefs::default()),
        }
    }

    pub fn save(&self, store: &WorkspaceStore, now_ms: i64) -> Result<(), SelfDebugError> {
        let norm = self.clone().normalized();
        let raw =
            serde_json::to_string(&norm).map_err(|e| SelfDebugError::Storage(e.to_string()))?;
        store
            .set_kv(DIAGNOSTIC_ASSISTANT_PREFS_KV, &raw, now_ms)
            .map_err(|e| SelfDebugError::Storage(e.to_string()))
    }
}

/// Read-only application snapshot supplied to the Diagnostic Assistant's introspection tools.
#[derive(Clone, Debug, Default)]
pub struct AppDiagnosticSnapshot {
    pub open_tabs: usize,
    pub active_pane: String,
    pub parked_panes: usize,
    pub proxy_listening: Option<String>,
    pub log_errors: usize,
    pub log_warnings: usize,
    pub recent_logs: Vec<AppLogEntry>,
    pub perf: PerfSummary,
}

/// Run a deterministic self-diagnostic health summary over `snapshot`.
pub fn run_self_diagnostic_report(snapshot: &AppDiagnosticSnapshot) -> String {
    let proxy = snapshot.proxy_listening.as_deref().unwrap_or("stopped");
    format!(
        "Workspace OK: {} tab(s), active pane `{}`, {} parked pane(s), proxy {}, logs ({} errors, {} warnings), render avg {:.2} ms ({:.0} fps, {} over-budget).",
        snapshot.open_tabs,
        snapshot.active_pane,
        snapshot.parked_panes,
        proxy,
        snapshot.log_errors,
        snapshot.log_warnings,
        snapshot.perf.avg_frame_ms,
        snapshot.perf.current_fps,
        snapshot.perf.over_budget_16ms
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_confines_paths_scrubs_secrets_and_searches() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-self-debug-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();

        let store = AssistantMemoryStore::open(&dir).unwrap();
        assert!(store.memory_get("../secret.md", 1, 10).is_err());
        assert!(store.memory_get("arbitrary.md", 1, 10).is_err());

        store
            .memory_write(
                &MemoryFile::Memory,
                WriteMode::Append,
                "Proxy listener port 8788 with Bearer secret_should_redact",
            )
            .unwrap();
        store
            .memory_write(
                &MemoryFile::Daily("2026-12-16".to_string()),
                WriteMode::Append,
                "Checked layout lint on desktop shell",
            )
            .unwrap();

        let content = store.memory_get("MEMORY.md", 1, 50).unwrap();
        assert!(!content.contains("secret_should_redact"));
        assert!(content.contains("[REDACTED]"));

        let hits = store.memory_search("layout lint", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].file, "memory/2026-12-16.md");
        assert_eq!(store.file_count(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_note_is_not_written_over_a_memory_file_that_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = AssistantMemoryStore::open(dir.path()).unwrap();
        let add = |note: &str| store.memory_write(&MemoryFile::Memory, WriteMode::Append, note);
        add("first").unwrap();
        let memory = dir.path().join(ASSISTANT_MEMORY_DIR).join("MEMORY.md");
        std::fs::write(&memory, b"caf\xe9\n").unwrap();
        assert!(add("second").is_err());
        assert_eq!(std::fs::read(&memory).unwrap(), b"caf\xe9\n");
    }

    #[test]
    fn schedule_protects_heartbeat_and_persists_runs() {
        let mut sched = DiagnosticSchedule::default();
        assert!(matches!(
            sched.delete_task(HEARTBEAT_TASK_ID),
            Err(SelfDebugError::HeartbeatCannotBeRemoved)
        ));
        assert!(
            sched
                .add_task("Bad", "Check", ScheduleWhen::Every { interval_secs: 10 })
                .is_err()
        );
        let id = sched
            .add_task(
                "Proxy health",
                "Verify proxy errors",
                ScheduleWhen::Daily {
                    hour: 9,
                    minute: 30,
                },
            )
            .unwrap()
            .id
            .clone();
        sched.record_run(&id, 1000, true, "All healthy").unwrap();
        sched.set_paused(&id, true).unwrap();

        let kv = WorkspaceStore::open_in_memory().unwrap();
        sched.save(&kv, 1000).unwrap();
        let loaded = DiagnosticSchedule::load(&kv).unwrap();
        assert_eq!(loaded.tasks.len(), 2);
        assert!(loaded.tasks[1].paused);
        assert_eq!(loaded.tasks[1].recent_runs.len(), 1);
    }
}

//! Structured application logging: bounded secret-redacted ring buffer, runtime per-target
//! filter directives, 16 MiB rotating JSONL file writer (2 backups), and redacted diagnostics export.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::store::WorkspaceStore;

/// Workspace KV key for persisted application logging preferences.
pub const APP_LOG_PREFS_KV: &str = "app_log_prefs_v1";
/// Default in-memory ring buffer entry capacity.
pub const DEFAULT_LOG_CAPACITY: usize = 4_096;
pub const LOG_CAPACITY_RANGE: (usize, usize) = (500, 20_000);
/// Default max file size before rotating (16 MiB).
pub const DEFAULT_ROTATE_BYTES: u64 = 16 * 1024 * 1024;
/// Number of rotated archive files retained (`penta.log.1`, `penta.log.2`).
pub const DEFAULT_ROTATE_BACKUPS: usize = 2;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AppLogError {
    #[error("invalid log filter directive `{0}`")]
    InvalidFilter(String),
    #[error("log I/O error: {0}")]
    Io(String),
    #[error("storage error: {0}")]
    Storage(String),
}

/// Ordered log severity level (higher discriminant = more verbose).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AppLogLevel {
    Error = 1,
    Warn = 2,
    #[default]
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl AppLogLevel {
    pub const ALL: [AppLogLevel; 5] = [
        AppLogLevel::Error,
        AppLogLevel::Warn,
        AppLogLevel::Info,
        AppLogLevel::Debug,
        AppLogLevel::Trace,
    ];

    pub fn tag(self) -> &'static str {
        match self {
            AppLogLevel::Error => "ERR",
            AppLogLevel::Warn => "WRN",
            AppLogLevel::Info => "INF",
            AppLogLevel::Debug => "DBG",
            AppLogLevel::Trace => "TRC",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AppLogLevel::Error => "Errors",
            AppLogLevel::Warn => "Warnings",
            AppLogLevel::Info => "Info",
            AppLogLevel::Debug => "Debug",
            AppLogLevel::Trace => "Trace",
        }
    }

    pub fn parse_level(raw: &str) -> Option<AppLogLevel> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" | "err" => Some(AppLogLevel::Error),
            "warn" | "warning" | "wrn" => Some(AppLogLevel::Warn),
            "info" | "inf" => Some(AppLogLevel::Info),
            "debug" | "dbg" => Some(AppLogLevel::Debug),
            "trace" | "trc" | "verbose" => Some(AppLogLevel::Trace),
            _ => None,
        }
    }
}

/// One structured application log entry (always redacted before retention/export).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLogEntry {
    pub seq: u64,
    pub timestamp_ms: i64,
    pub level: AppLogLevel,
    pub target: String,
    pub message: String,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// Runtime filter directive (`warn,proxy=debug,agent=trace`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFilterDirective {
    pub default_level: AppLogLevel,
    pub targets: Vec<(String, AppLogLevel)>,
}

impl Default for LogFilterDirective {
    fn default() -> LogFilterDirective {
        LogFilterDirective {
            default_level: AppLogLevel::Info,
            targets: Vec::new(),
        }
    }
}

impl LogFilterDirective {
    pub fn parse(raw: &str) -> Result<LogFilterDirective, AppLogError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(LogFilterDirective::default());
        }
        let mut default_level = AppLogLevel::Info;
        let mut targets = Vec::new();
        for part in trimmed.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((target, lvl_raw)) = p.split_once('=') {
                let target = target.trim();
                let lvl = AppLogLevel::parse_level(lvl_raw)
                    .ok_or_else(|| AppLogError::InvalidFilter(p.to_string()))?;
                if target.is_empty() {
                    return Err(AppLogError::InvalidFilter(p.to_string()));
                }
                targets.push((target.to_string(), lvl));
            } else {
                default_level = AppLogLevel::parse_level(p)
                    .ok_or_else(|| AppLogError::InvalidFilter(p.to_string()))?;
            }
        }
        // Longest target prefix wins when matching.
        targets.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        Ok(LogFilterDirective {
            default_level,
            targets,
        })
    }

    /// Returns `true` if a record with `(level, target)` passes this directive.
    pub fn matches(&self, level: AppLogLevel, target: &str) -> bool {
        for (prefix, max_lvl) in &self.targets {
            if target == prefix
                || target
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with("::") || rest.starts_with('.'))
            {
                return level <= *max_lvl;
            }
        }
        level <= self.default_level
    }
}

static REDACT_PATTERNS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let specs = [
        (
            r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED_PEM_KEY]",
        ),
        (
            r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}",
            "Bearer [REDACTED]",
        ),
        (r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}", "Basic [REDACTED]"),
        (
            r"(?i)(authorization\s*[:=]\s*)([^\r\n,;]+)",
            "${1}[REDACTED]",
        ),
        (r"\bsk-[A-Za-z0-9_\-]{12,}\b", "[REDACTED_API_KEY]"),
        (r"\bgh[pousr]_[A-Za-z0-9]{16,}\b", "[REDACTED_TOKEN]"),
        (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
    ];
    specs
        .into_iter()
        .filter_map(|(pat, rep)| Regex::new(pat).ok().map(|re| (re, rep)))
        .collect()
});

/// Deterministic secret redactor applied on ingestion, file write, and bundle export.
#[derive(Debug, Default)]
pub struct LogRedactor;

impl LogRedactor {
    pub fn scrub(input: &str) -> String {
        let mut out = input.to_string();
        for (re, rep) in REDACT_PATTERNS.iter() {
            out = re.replace_all(&out, *rep).into_owned();
        }
        out
    }
}

/// Persisted log viewer and capture preferences.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppLogPrefs {
    pub filter_directive: String,
    pub max_level: AppLogLevel,
    pub show_timestamps: bool,
    pub ring_capacity: usize,
    pub write_to_file: bool,
}

impl Default for AppLogPrefs {
    fn default() -> AppLogPrefs {
        AppLogPrefs {
            filter_directive: "info".to_string(),
            max_level: AppLogLevel::Info,
            show_timestamps: true,
            ring_capacity: DEFAULT_LOG_CAPACITY,
            write_to_file: true,
        }
    }
}

impl AppLogPrefs {
    pub fn normalized(mut self) -> AppLogPrefs {
        self.ring_capacity = self
            .ring_capacity
            .clamp(LOG_CAPACITY_RANGE.0, LOG_CAPACITY_RANGE.1);
        self
    }

    pub fn load(store: &WorkspaceStore) -> Result<AppLogPrefs, AppLogError> {
        match store
            .get_kv(APP_LOG_PREFS_KV)
            .map_err(|e| AppLogError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str::<AppLogPrefs>(&raw)
                .map(AppLogPrefs::normalized)
                .map_err(|e| AppLogError::Storage(format!("corrupt app log prefs: {e}"))),
            None => Ok(AppLogPrefs::default()),
        }
    }

    pub fn save(&self, store: &WorkspaceStore, now_ms: i64) -> Result<(), AppLogError> {
        let norm = self.clone().normalized();
        let raw = serde_json::to_string(&norm).map_err(|e| AppLogError::Storage(e.to_string()))?;
        store
            .set_kv(APP_LOG_PREFS_KV, &raw, now_ms)
            .map_err(|e| AppLogError::Storage(e.to_string()))
    }
}

/// Bounded in-memory structured log ring buffer with live filtering and counters.
#[derive(Clone, Debug)]
pub struct AppLogRingBuffer {
    entries: VecDeque<AppLogEntry>,
    capacity: usize,
    next_seq: u64,
    directive: LogFilterDirective,
}

impl Default for AppLogRingBuffer {
    fn default() -> AppLogRingBuffer {
        AppLogRingBuffer::new(DEFAULT_LOG_CAPACITY)
    }
}

impl AppLogRingBuffer {
    pub fn new(capacity: usize) -> AppLogRingBuffer {
        let cap = capacity.clamp(LOG_CAPACITY_RANGE.0, LOG_CAPACITY_RANGE.1);
        AppLogRingBuffer {
            entries: VecDeque::with_capacity(cap.min(1024)),
            capacity: cap,
            next_seq: 1,
            directive: LogFilterDirective::default(),
        }
    }

    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.clamp(LOG_CAPACITY_RANGE.0, LOG_CAPACITY_RANGE.1);
        while self.entries.len() > self.capacity {
            let _ = self.entries.pop_front();
        }
    }

    pub fn set_filter(&mut self, directive: LogFilterDirective) {
        self.directive = directive;
    }

    pub fn push(
        &mut self,
        timestamp_ms: i64,
        level: AppLogLevel,
        target: impl Into<String>,
        message: impl AsRef<str>,
        fields: BTreeMap<String, String>,
    ) -> Option<AppLogEntry> {
        let target = target.into();
        if !self.directive.matches(level, &target) {
            return None;
        }
        let scrubbed_fields = fields
            .into_iter()
            .map(|(k, v)| (k, LogRedactor::scrub(&v)))
            .collect();
        let entry = AppLogEntry {
            seq: self.next_seq,
            timestamp_ms,
            level,
            target,
            message: LogRedactor::scrub(message.as_ref()),
            fields: scrubbed_fields,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        if self.entries.len() >= self.capacity {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(entry.clone());
        Some(entry)
    }

    pub fn query(&self, max_level: AppLogLevel, search: &str, limit: usize) -> Vec<AppLogEntry> {
        let needle = search.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .rev()
            .filter(|e| e.level <= max_level)
            .filter(|e| {
                needle.is_empty()
                    || e.message.to_ascii_lowercase().contains(&needle)
                    || e.target.to_ascii_lowercase().contains(&needle)
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut errors = 0usize;
        let mut warns = 0usize;
        for e in &self.entries {
            match e.level {
                AppLogLevel::Error => errors += 1,
                AppLogLevel::Warn => warns += 1,
                _ => {}
            }
        }
        (errors, warns, self.entries.len())
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn export_jsonl(&self) -> String {
        let mut out = String::new();
        for e in &self.entries {
            if let Ok(line) = serde_json::to_string(e) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }
}

/// Rotating JSONL log file writer enforcing max file size and bounded backup count.
#[derive(Debug, Clone)]
pub struct RotatingLogWriter {
    path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
}

impl RotatingLogWriter {
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64, max_backups: usize) -> RotatingLogWriter {
        RotatingLogWriter {
            path: path.into(),
            max_bytes: max_bytes.max(1024),
            max_backups: max_backups.min(10),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append_entry(&self, entry: &AppLogEntry) -> Result<(), AppLogError> {
        if let Some(parent) = self.path.parent() {
            let mut folder = fs::DirBuilder::new();
            folder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
            folder
                .create(parent)
                .map_err(|e| AppLogError::Io(e.to_string()))?;
        }
        let mut scrubbed = entry.clone();
        scrubbed.message = LogRedactor::scrub(&scrubbed.message);
        for v in scrubbed.fields.values_mut() {
            *v = LogRedactor::scrub(v);
        }
        let mut line =
            serde_json::to_string(&scrubbed).map_err(|e| AppLogError::Io(e.to_string()))?;
        line.push('\n');

        let current_len = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if current_len.saturating_add(line.len() as u64) > self.max_bytes {
            self.rotate()?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options
            .open(&self.path)
            .map_err(|e| AppLogError::Io(e.to_string()))?;
        f.write_all(line.as_bytes())
            .map_err(|e| AppLogError::Io(e.to_string()))
    }

    fn rotate(&self) -> Result<(), AppLogError> {
        if self.max_backups == 0 {
            let _ = fs::remove_file(&self.path);
            return Ok(());
        }
        let oldest = self.backup_path(self.max_backups);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }
        for idx in (1..self.max_backups).rev() {
            let src = self.backup_path(idx);
            let dst = self.backup_path(idx + 1);
            if src.exists() {
                fs::rename(&src, &dst).map_err(|e| AppLogError::Io(e.to_string()))?;
            }
        }
        if self.path.exists() {
            let dst = self.backup_path(1);
            fs::rename(&self.path, &dst).map_err(|e| AppLogError::Io(e.to_string()))?;
        }
        Ok(())
    }

    fn backup_path(&self, idx: usize) -> PathBuf {
        let mut s = self.path.as_os_str().to_os_string();
        s.push(format!(".{idx}"));
        PathBuf::from(s)
    }
}

/// Sanitized diagnostics snapshot suitable for attaching to bug reports.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    pub app_version: String,
    pub generated_at_ms: i64,
    pub filter_directive: String,
    pub error_count: usize,
    pub warn_count: usize,
    pub total_entries: usize,
    pub settings_summary: BTreeMap<String, String>,
    pub recent_logs: Vec<AppLogEntry>,
}

impl DiagnosticsBundle {
    pub fn build(
        app_version: impl Into<String>,
        generated_at_ms: i64,
        filter_directive: impl Into<String>,
        buffer: &AppLogRingBuffer,
        settings_summary: BTreeMap<String, String>,
    ) -> DiagnosticsBundle {
        let (error_count, warn_count, total_entries) = buffer.counts();
        let scrubbed_summary = settings_summary
            .into_iter()
            .map(|(k, v)| (k, LogRedactor::scrub(&v)))
            .collect();
        DiagnosticsBundle {
            app_version: app_version.into(),
            generated_at_ms,
            filter_directive: filter_directive.into(),
            error_count,
            warn_count,
            total_entries,
            settings_summary: scrubbed_summary,
            recent_logs: buffer.query(AppLogLevel::Trace, "", 500),
        }
    }

    pub fn to_pretty_json(&self) -> Result<String, AppLogError> {
        serde_json::to_string_pretty(self).map_err(|e| AppLogError::Io(e.to_string()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn filter_directive_matches_per_target_overrides() {
        let f = LogFilterDirective::parse("warn,proxy=debug,agent::pool=trace").unwrap();
        assert!(f.matches(AppLogLevel::Warn, "domain"));
        assert!(!f.matches(AppLogLevel::Info, "domain"));
        assert!(f.matches(AppLogLevel::Debug, "proxy::mitm"));
        assert!(!f.matches(AppLogLevel::Trace, "proxy::mitm"));
        assert!(f.matches(AppLogLevel::Trace, "agent::pool::sse"));
        assert!(LogFilterDirective::parse("badlevel").is_err());
    }

    #[test]
    fn redactor_scrubs_tokens_keys_and_pem_blocks() {
        let raw = "Authorization: Bearer eyJhbGciOi.secret.token key=sk-1234567890abcdef -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        let scrubbed = LogRedactor::scrub(raw);
        assert!(!scrubbed.contains("eyJhbGciOi"));
        assert!(!scrubbed.contains("sk-1234567890abcdef"));
        assert!(!scrubbed.contains("BEGIN PRIVATE KEY"));
        assert!(scrubbed.contains("[REDACTED"));
    }

    #[test]
    fn ring_buffer_evicts_and_rotating_writer_keeps_two_backups() {
        let mut buf = AppLogRingBuffer::new(500);
        for i in 0..600 {
            buf.push(
                i,
                AppLogLevel::Info,
                "domain",
                format!("msg {i}"),
                BTreeMap::new(),
            );
        }
        assert_eq!(buf.counts().2, 500);

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir_path = std::env::temp_dir().join(format!("penta-app-log-test-{nanos}"));
        fs::create_dir_all(&dir_path).unwrap();
        let writer = RotatingLogWriter::new(dir_path.join("penta.log"), 1024, 2);
        for i in 0..40 {
            let entry = AppLogEntry {
                seq: i,
                timestamp_ms: i as i64,
                level: AppLogLevel::Warn,
                target: "proxy".to_string(),
                message: format!("Authorization: Bearer secret_token_value_{i:040}"),
                fields: BTreeMap::new(),
            };
            writer.append_entry(&entry).unwrap();
        }
        assert!(dir_path.join("penta.log").exists());
        assert!(dir_path.join("penta.log.1").exists());
        assert!(dir_path.join("penta.log.2").exists());
        assert!(!dir_path.join("penta.log.3").exists());
        let contents = fs::read_to_string(dir_path.join("penta.log")).unwrap();
        assert!(!contents.contains("secret_token_value"));
        let _ = fs::remove_dir_all(&dir_path);
    }
}

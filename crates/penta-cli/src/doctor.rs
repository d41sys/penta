//! Offline workspace diagnostics (`penta doctor`) and CI severity exit-code gate (`penta gate`).
//!
//! All diagnostics are strictly offline, read-only, symlink-safe, and spawn ZERO subprocesses.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::ValueEnum;
use penta_core::{FindingRecord, WorkspaceLayout, WorkspaceStore, load_manifest};
use penta_protect::{ScanSurface, SecretScanner};
use serde_json::{Value, json};

/// Maximum `penta.yaml` or `plugin.yaml` size inspected by `penta doctor` (256 KiB).
pub const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;

/// Maximum number of plugin bundle subdirectories inspected in a single doctor pass.
pub const MAX_PLUGIN_BUNDLES: usize = 128;

/// Standard SQLite 3 database header prefix (16 bytes).
const SQLITE3_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Optional external RE & security binaries probed on `PATH` without subprocess execution.
const EXTERNAL_TOOLS: &[(&str, &str)] = &[
    (
        "nmap",
        "Install nmap via your OS package manager (e.g., `brew install nmap` or `apt install nmap`).",
    ),
    (
        "trivy",
        "Install Trivy for container/IaC vulnerability scanning (e.g., `brew install trivy`).",
    ),
    (
        "jadx",
        "Install jadx for Android DEX/APK decompilation (e.g., `brew install jadx`).",
    ),
    (
        "yara-x",
        "Install yara-x (`cargo install yara-x-cli` or release binary) for binary pattern matching.",
    ),
    (
        "floss",
        "Install FLARE FLOSS for obfuscated string extraction from binaries.",
    ),
    (
        "capa",
        "Install FLARE capa for static malware/binary capability identification.",
    ),
    (
        "kraftwerk",
        "Install kraftwerk if using external firmware/binary analysis workflows.",
    ),
];

/// Errors returned by doctor/gate parsing and symlink-safe workspace loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorError {
    InvalidSeverityThreshold(String),
    InvalidWorkspace { path: PathBuf, reason: String },
    InvalidDatabase { path: PathBuf, reason: String },
    StoreError(String),
}

impl fmt::Display for DoctorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSeverityThreshold(raw) => write!(
                f,
                "invalid severity threshold '{raw}': expected one of info, low, medium, high, critical"
            ),
            Self::InvalidWorkspace { path, reason } => {
                write!(f, "invalid workspace '{}': {reason}", path.display())
            }
            Self::InvalidDatabase { path, reason } => {
                write!(
                    f,
                    "invalid workspace database '{}': {reason}",
                    path.display()
                )
            }
            Self::StoreError(msg) => write!(f, "workspace store error: {msg}"),
        }
    }
}

impl std::error::Error for DoctorError {}

/// Outcome status of an individual diagnostic check or overall doctor report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

impl DoctorStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Warn => "Warn",
            Self::Fail => "Fail",
        }
    }

    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

impl fmt::Display for DoctorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single diagnostic check result emitted by [`run_doctor_diagnostics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub id: String,
    pub category: String,
    pub status: DoctorStatus,
    pub summary: String,
    pub remediation: Option<String>,
}

impl DoctorCheck {
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "category": self.category,
            "status": self.status.as_str(),
            "summary": self.summary,
            "remediation": self.remediation,
        })
    }
}

/// Aggregated offline diagnostic report returned by [`run_doctor_diagnostics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub overall: DoctorStatus,
    pub checks: Vec<DoctorCheck>,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
}

impl DoctorReport {
    #[must_use]
    pub fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let mut pass_count = 0usize;
        let mut warn_count = 0usize;
        let mut fail_count = 0usize;
        for check in &checks {
            match check.status {
                DoctorStatus::Pass => pass_count += 1,
                DoctorStatus::Warn => warn_count += 1,
                DoctorStatus::Fail => fail_count += 1,
            }
        }
        let overall = if fail_count > 0 {
            DoctorStatus::Fail
        } else if warn_count > 0 {
            DoctorStatus::Warn
        } else {
            DoctorStatus::Pass
        };
        Self {
            overall,
            checks,
            pass_count,
            warn_count,
            fail_count,
        }
    }

    /// Exit code convention for `penta doctor`: `0` on Pass/Warn, `1` on Fail.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self.overall {
            DoctorStatus::Fail => 1,
            DoctorStatus::Pass | DoctorStatus::Warn => 0,
        }
    }

    #[must_use]
    pub fn to_json(&self) -> Value {
        let checks_json: Vec<Value> = self.checks.iter().map(DoctorCheck::to_json).collect();
        json!({
            "overall": self.overall.as_str(),
            "pass_count": self.pass_count,
            "warn_count": self.warn_count,
            "fail_count": self.fail_count,
            "checks": checks_json,
        })
    }

    #[must_use]
    pub fn render_table(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Penta Doctor — Overall: {} ({} pass, {} warn, {} fail)\n",
            self.overall.badge(),
            self.pass_count,
            self.warn_count,
            self.fail_count
        ));
        for check in &self.checks {
            out.push_str(&format!(
                "  [{:<4}] {:<10} {:<24} {}\n",
                check.status.badge(),
                check.category,
                check.id,
                check.summary
            ));
            if let Some(remediation) = &check.remediation {
                out.push_str(&format!("         remediation: {remediation}\n"));
            }
        }
        out
    }
}

/// Configuration for [`run_doctor_diagnostics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
    pub workspace_dir: PathBuf,
    pub plugins_dir: Option<PathBuf>,
    /// Injectable `PATH` value for deterministic offline testing without reading or mutating `$PATH`.
    pub path_env: Option<OsString>,
}

/// Strictly ordered severity threshold for CI gating (`Info < Low < Medium < High < Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum)]
pub enum SeverityThreshold {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityThreshold {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
    pub fn parse_str(s: &str) -> Result<Self, DoctorError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" | "moderate" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(DoctorError::InvalidSeverityThreshold(s.to_string())),
        }
    }
}

impl fmt::Display for SeverityThreshold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SeverityThreshold {
    type Err = DoctorError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

/// Per-severity finding counts computed by [`evaluate_severity_gate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub unknown: usize,
}

impl SeverityCounts {
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "info": self.info,
            "unknown": self.unknown,
        })
    }
}

/// Result of evaluating workspace findings against a [`SeverityThreshold`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeverityGateReport {
    pub threshold: SeverityThreshold,
    pub include_resolved: bool,
    pub total_findings: usize,
    pub evaluated_findings: usize,
    pub excluded_resolved: usize,
    pub counts: SeverityCounts,
    pub breached: bool,
    pub breaching_count: usize,
    pub breaching_finding_ids: Vec<String>,
    pub max_open_severity: Option<String>,
    pub exit_code: i32,
}

impl SeverityGateReport {
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "threshold": self.threshold.as_str(),
            "include_resolved": self.include_resolved,
            "total_findings": self.total_findings,
            "evaluated_findings": self.evaluated_findings,
            "excluded_resolved": self.excluded_resolved,
            "counts": self.counts.to_json(),
            "breached": self.breached,
            "breaching_count": self.breaching_count,
            "breaching_finding_ids": self.breaching_finding_ids,
            "max_open_severity": self.max_open_severity,
            "exit_code": self.exit_code,
        })
    }

    #[must_use]
    pub fn render_summary(&self) -> String {
        let verdict = if self.breached { "BREACHED" } else { "PASS" };
        let max_sev = self.max_open_severity.as_deref().unwrap_or("none");
        format!(
            "Severity gate {verdict} (threshold={}, include_resolved={}, evaluated={}/{}, excluded_resolved={}, breaching={}, max_open_severity={}, exit_code={})\n  counts: critical={} high={} medium={} low={} info={} unknown={}",
            self.threshold.as_str(),
            self.include_resolved,
            self.evaluated_findings,
            self.total_findings,
            self.excluded_resolved,
            self.breaching_count,
            max_sev,
            self.exit_code,
            self.counts.critical,
            self.counts.high,
            self.counts.medium,
            self.counts.low,
            self.counts.info,
            self.counts.unknown,
        )
    }
}

/// Returns `true` when a `FindingRecord.status` represents a resolved or suppressed finding.
#[must_use]
pub fn is_resolved_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "fixed"
            | "false_positive"
            | "accepted_risk"
            | "closed"
            | "resolved"
            | "duplicate"
            | "ignored"
    )
}

/// Evaluate workspace findings against a CI severity gate threshold.
///
/// Resolved findings (`fixed`, `false_positive`, `accepted_risk`, `closed`, `resolved`,
/// `duplicate`, `ignored`) are excluded unless `include_resolved` is `true`.
/// Returns `exit_code == 0` when clean and `exit_code == 2` when breached.
#[must_use]
pub fn evaluate_severity_gate(
    findings: &[FindingRecord],
    threshold: SeverityThreshold,
    include_resolved: bool,
) -> SeverityGateReport {
    let mut counts = SeverityCounts::default();
    let mut evaluated_findings = 0usize;
    let mut excluded_resolved = 0usize;
    let mut breaching_finding_ids = Vec::new();
    let mut max_sev: Option<SeverityThreshold> = None;

    for finding in findings {
        if !include_resolved && is_resolved_status(&finding.status) {
            excluded_resolved += 1;
            continue;
        }
        evaluated_findings += 1;

        match SeverityThreshold::parse_str(&finding.severity) {
            Ok(sev) => {
                match sev {
                    SeverityThreshold::Critical => counts.critical += 1,
                    SeverityThreshold::High => counts.high += 1,
                    SeverityThreshold::Medium => counts.medium += 1,
                    SeverityThreshold::Low => counts.low += 1,
                    SeverityThreshold::Info => counts.info += 1,
                }
                max_sev = Some(match max_sev {
                    Some(prev) => prev.max(sev),
                    None => sev,
                });
                if sev >= threshold {
                    breaching_finding_ids.push(finding.id.clone());
                }
            }
            Err(_) => {
                counts.unknown += 1;
            }
        }
    }

    let breaching_count = breaching_finding_ids.len();
    let breached = breaching_count > 0;
    let exit_code = if breached { 2 } else { 0 };

    SeverityGateReport {
        threshold,
        include_resolved,
        total_findings: findings.len(),
        evaluated_findings,
        excluded_resolved,
        counts,
        breached,
        breaching_count,
        breaching_finding_ids,
        max_open_severity: max_sev.map(|s| s.as_str().to_string()),
        exit_code,
    }
}

/// Load findings from a workspace SQLite ledger after enforcing symlink and SQLite header checks.
///
/// Refuses symlinked workspace directories, symlinked `workspace.sqlite` (and `-wal`/`-shm`),
/// missing databases, and non-SQLite files without creating or modifying files on disk.
pub fn load_findings_for_gate(workspace: &Path) -> Result<Vec<FindingRecord>, DoctorError> {
    validate_workspace_dir(workspace)?;
    let layout = WorkspaceLayout::from_root(workspace);
    validate_sqlite_file_no_symlink(&layout.db_file)?;
    let store = WorkspaceStore::open(&layout.db_file)
        .map_err(|e| DoctorError::StoreError(e.to_string()))?;
    store
        .list_findings()
        .map_err(|e| DoctorError::StoreError(e.to_string()))
}

/// Run all offline, read-only, zero-subprocess workspace diagnostics.
#[must_use]
pub fn run_doctor_diagnostics(opts: &DoctorOptions) -> DoctorReport {
    let mut checks = Vec::new();
    let workspace_ok = check_workspace_dir(&opts.workspace_dir, &mut checks);

    if workspace_ok {
        check_sqlite_database(&opts.workspace_dir, &mut checks);
        check_penta_config(&opts.workspace_dir, &mut checks);
        check_plugins_dir(
            &opts.workspace_dir,
            opts.plugins_dir.as_deref(),
            &mut checks,
        );
    } else if let Some(plugins_dir) = opts.plugins_dir.as_deref() {
        check_plugins_dir(&opts.workspace_dir, Some(plugins_dir), &mut checks);
    }

    let effective_path = opts
        .path_env
        .clone()
        .or_else(|| std::env::var_os("PATH"))
        .unwrap_or_default();
    check_external_tools(&effective_path, &mut checks);

    DoctorReport::from_checks(checks)
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

fn open_regular_file_no_symlink(path: &Path) -> io::Result<fs::File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is a symbolic link",
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    opts.open(path)
}

fn read_bounded_utf8_no_symlink(path: &Path, max_bytes: u64) -> Result<String, String> {
    let file = open_regular_file_no_symlink(path)
        .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect metadata for '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum allowed size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }

    let capacity = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if (bytes.len() as u64) > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum allowed size ({} bytes)",
            path.display(),
            max_bytes
        ));
    }
    String::from_utf8(bytes).map_err(|e| format!("'{}' is not valid UTF-8: {e}", path.display()))
}

fn validate_workspace_dir(workspace: &Path) -> Result<(), DoctorError> {
    match fs::symlink_metadata(workspace) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DoctorError::InvalidWorkspace {
                    path: workspace.to_path_buf(),
                    reason: "refusing symlinked workspace directory".to_string(),
                });
            }
            if !meta.is_dir() {
                return Err(DoctorError::InvalidWorkspace {
                    path: workspace.to_path_buf(),
                    reason: "path is not a directory".to_string(),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(DoctorError::InvalidWorkspace {
            path: workspace.to_path_buf(),
            reason: "directory does not exist".to_string(),
        }),
        Err(err) => Err(DoctorError::InvalidWorkspace {
            path: workspace.to_path_buf(),
            reason: format!("failed to inspect directory: {err}"),
        }),
    }
}

fn validate_sqlite_file_no_symlink(db_path: &Path) -> Result<fs::Metadata, DoctorError> {
    let meta = match fs::symlink_metadata(db_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(DoctorError::InvalidDatabase {
                path: db_path.to_path_buf(),
                reason: "workspace.sqlite does not exist".to_string(),
            });
        }
        Err(err) => {
            return Err(DoctorError::InvalidDatabase {
                path: db_path.to_path_buf(),
                reason: format!("failed to inspect workspace.sqlite: {err}"),
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: "refusing symlinked workspace.sqlite".to_string(),
        });
    }
    if !meta.is_file() {
        return Err(DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: "workspace.sqlite is not a regular file".to_string(),
        });
    }

    // Also refuse symlinked SQLite WAL/SHM sidecar files before opening SQLite.
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        if let Ok(sidecar_meta) = fs::symlink_metadata(&sidecar_path)
            && sidecar_meta.file_type().is_symlink()
        {
            return Err(DoctorError::InvalidDatabase {
                path: sidecar_path,
                reason: format!("refusing symlinked SQLite sidecar file ({suffix})"),
            });
        }
    }

    // Verify SQLite 3 magic header using O_NOFOLLOW without modifying the file.
    let mut file =
        open_regular_file_no_symlink(db_path).map_err(|err| DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!("failed to open workspace.sqlite safely: {err}"),
        })?;
    let mut header = [0u8; 16];
    let n = file
        .read(&mut header)
        .map_err(|err| DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!("failed to read SQLite header: {err}"),
        })?;
    if n < SQLITE3_HEADER_MAGIC.len() || &header != SQLITE3_HEADER_MAGIC {
        return Err(DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: "file does not start with a valid SQLite 3 header".to_string(),
        });
    }

    Ok(meta)
}

fn check_workspace_dir(workspace: &Path, checks: &mut Vec<DoctorCheck>) -> bool {
    match validate_workspace_dir(workspace) {
        Ok(()) => {
            checks.push(DoctorCheck {
                id: "workspace.directory".to_string(),
                category: "workspace".to_string(),
                status: DoctorStatus::Pass,
                summary: format!(
                    "Workspace directory '{}' is a valid regular directory",
                    workspace.display()
                ),
                remediation: None,
            });
            true
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "workspace.directory".to_string(),
                category: "workspace".to_string(),
                status: DoctorStatus::Fail,
                summary: err.to_string(),
                remediation: Some(format!(
                    "Initialize a non-symlink workspace directory with `penta init {} --scope <host>`.",
                    workspace.display()
                )),
            });
            false
        }
    }
}

fn check_sqlite_database(workspace: &Path, checks: &mut Vec<DoctorCheck>) {
    let layout = WorkspaceLayout::from_root(workspace);
    let meta = match validate_sqlite_file_no_symlink(&layout.db_file) {
        Ok(m) => m,
        Err(err) => {
            checks.push(DoctorCheck {
                id: "sqlite.database".to_string(),
                category: "database".to_string(),
                status: DoctorStatus::Fail,
                summary: err.to_string(),
                remediation: Some(format!(
                    "Ensure '{}' is a regular non-symlink SQLite database initialized by `penta init`.",
                    layout.db_file.display()
                )),
            });
            return;
        }
    };

    check_sqlite_permissions(&layout.db_file, &meta, checks);

    match WorkspaceStore::open(&layout.db_file) {
        Ok(store) => match (store.applied_migrations(), store.list_findings()) {
            (Ok(migrations), Ok(findings)) => {
                checks.push(DoctorCheck {
                    id: "sqlite.database".to_string(),
                    category: "database".to_string(),
                    status: DoctorStatus::Pass,
                    summary: format!(
                        "SQLite ledger healthy ({} migration(s) verified, {} finding(s) stored)",
                        migrations.len(),
                        findings.len()
                    ),
                    remediation: None,
                });
            }
            (Err(err), _) | (_, Err(err)) => {
                checks.push(DoctorCheck {
                    id: "sqlite.database".to_string(),
                    category: "database".to_string(),
                    status: DoctorStatus::Fail,
                    summary: format!("SQLite ledger query check failed: {err}"),
                    remediation: Some(
                        "Inspect workspace.sqlite integrity or restore from a verified `penta archive` backup."
                            .to_string(),
                    ),
                });
            }
        },
        Err(err) => {
            checks.push(DoctorCheck {
                id: "sqlite.database".to_string(),
                category: "database".to_string(),
                status: DoctorStatus::Fail,
                summary: format!("SQLite ledger health check failed: {err}"),
                remediation: Some(
                    "Repair or restore workspace.sqlite from a verified `penta archive` backup."
                        .to_string(),
                ),
            });
        }
    }
}

fn check_sqlite_permissions(db_path: &Path, meta: &fs::Metadata, checks: &mut Vec<DoctorCheck>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 == 0 {
            checks.push(DoctorCheck {
                id: "sqlite.permissions".to_string(),
                category: "security".to_string(),
                status: DoctorStatus::Pass,
                summary: format!("workspace.sqlite permissions are owner-only (0o{mode:03o})"),
                remediation: None,
            });
        } else {
            checks.push(DoctorCheck {
                id: "sqlite.permissions".to_string(),
                category: "security".to_string(),
                status: DoctorStatus::Warn,
                summary: format!(
                    "workspace.sqlite permissions are 0o{mode:03o} (group/other access permitted)"
                ),
                remediation: Some(format!(
                    "Run `chmod 600 {}` to restrict workspace.sqlite permissions to 0o600.",
                    db_path.display()
                )),
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (db_path, meta);
        checks.push(DoctorCheck {
            id: "sqlite.permissions".to_string(),
            category: "security".to_string(),
            status: DoctorStatus::Pass,
            summary: "POSIX permission mode check skipped on non-Unix platform".to_string(),
            remediation: None,
        });
    }
}

fn check_penta_config(workspace: &Path, checks: &mut Vec<DoctorCheck>) {
    let layout = WorkspaceLayout::from_root(workspace);
    let config_path = &layout.config_file;

    let meta = match fs::symlink_metadata(config_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            checks.push(DoctorCheck {
                id: "config.manifest".to_string(),
                category: "config".to_string(),
                status: DoctorStatus::Warn,
                summary: "penta.yaml not found in workspace directory".to_string(),
                remediation: Some(format!(
                    "Run `penta init {} --scope <host>` to create a scoped penta.yaml manifest.",
                    workspace.display()
                )),
            });
            return;
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "config.manifest".to_string(),
                category: "config".to_string(),
                status: DoctorStatus::Fail,
                summary: format!("Failed to inspect penta.yaml: {err}"),
                remediation: Some("Verify filesystem permissions on penta.yaml.".to_string()),
            });
            return;
        }
    };

    if meta.file_type().is_symlink() {
        checks.push(DoctorCheck {
            id: "config.manifest".to_string(),
            category: "config".to_string(),
            status: DoctorStatus::Fail,
            summary: "Refusing symlinked penta.yaml configuration file".to_string(),
            remediation: Some(
                "Replace the penta.yaml symlink with a regular file inside the workspace directory."
                    .to_string(),
            ),
        });
        return;
    }

    if !meta.is_file() {
        checks.push(DoctorCheck {
            id: "config.manifest".to_string(),
            category: "config".to_string(),
            status: DoctorStatus::Fail,
            summary: "penta.yaml is not a regular file".to_string(),
            remediation: Some(
                "Ensure penta.yaml is a regular UTF-8 YAML file (<= 256 KiB).".to_string(),
            ),
        });
        return;
    }

    let raw = match read_bounded_utf8_no_symlink(config_path, MAX_CONFIG_FILE_BYTES) {
        Ok(content) => content,
        Err(err) => {
            checks.push(DoctorCheck {
                id: "config.manifest".to_string(),
                category: "config".to_string(),
                status: DoctorStatus::Fail,
                summary: format!("Failed to read penta.yaml within 256 KiB bound: {err}"),
                remediation: Some(
                    "Ensure penta.yaml is a valid UTF-8 file no larger than 256 KiB.".to_string(),
                ),
            });
            return;
        }
    };

    // Always run secret/PII hygiene scan on penta.yaml before reporting any parse details.
    let scanner = SecretScanner::new();
    let secret_hits =
        scanner.scan_text(&raw, ScanSurface::RepositoryFile, "penta.yaml", None, None);
    if secret_hits.is_empty() {
        checks.push(DoctorCheck {
            id: "config.secret_hygiene".to_string(),
            category: "security".to_string(),
            status: DoctorStatus::Pass,
            summary: "No plaintext secrets or PII detected in penta.yaml".to_string(),
            remediation: None,
        });
    } else {
        let rules: BTreeSet<&str> = secret_hits.iter().map(|h| h.detector_id.as_str()).collect();
        let rule_list: Vec<&str> = rules.into_iter().collect();
        checks.push(DoctorCheck {
            id: "config.secret_hygiene".to_string(),
            category: "security".to_string(),
            status: DoctorStatus::Fail,
            summary: format!(
                "Detected {} plaintext secret/PII finding(s) in penta.yaml (rules: {})",
                secret_hits.len(),
                rule_list.join(", ")
            ),
            remediation: Some(
                "Remove plaintext credentials from penta.yaml, rotate exposed secrets, and store them in Penta Vault (`penta protect vault put`)."
                    .to_string(),
            ),
        });
    }

    // Parse YAML manifest safely (re-verify non-symlink and redact any error string).
    match load_manifest(&layout) {
        Ok(manifest) => {
            let passive_posture = if manifest.scope.passive_only_lock {
                "passive_only_lock=true (NIST SP 800-82 active lock enabled)"
            } else {
                "passive_only_lock=false (active testing permitted within allowlist)"
            };
            if manifest.scope.allow.is_empty() && !manifest.scope.allow_loopback_lab {
                checks.push(DoctorCheck {
                    id: "config.manifest".to_string(),
                    category: "config".to_string(),
                    status: DoctorStatus::Warn,
                    summary: format!(
                        "penta.yaml parsed (name='{}', scope.allow=0 [fail-closed], {passive_posture})",
                        manifest.name
                    ),
                    remediation: Some(
                        "Add authorized target host(s) under `scope.allow` in penta.yaml before running assessments."
                            .to_string(),
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    id: "config.manifest".to_string(),
                    category: "config".to_string(),
                    status: DoctorStatus::Pass,
                    summary: format!(
                        "penta.yaml valid (name='{}', scope.allow={}, {passive_posture})",
                        manifest.name,
                        manifest.scope.allow.len()
                    ),
                    remediation: None,
                });
            }
        }
        Err(err) => {
            let summary = if secret_hits.is_empty() {
                let (redacted_err, _) = scanner.redact_text_for_export(&err.to_string());
                format!("Failed to parse penta.yaml: {redacted_err}")
            } else {
                "Failed to parse penta.yaml (parser details omitted because plaintext secrets were detected)"
                    .to_string()
            };
            checks.push(DoctorCheck {
                id: "config.manifest".to_string(),
                category: "config".to_string(),
                status: DoctorStatus::Fail,
                summary,
                remediation: Some(
                    "Fix YAML syntax and required fields (`apiVersion`, `name`, `mode`, `scope`) in penta.yaml."
                        .to_string(),
                ),
            });
        }
    }
}

fn check_plugins_dir(
    workspace: &Path,
    explicit_plugins_dir: Option<&Path>,
    checks: &mut Vec<DoctorCheck>,
) {
    let default_dir = WorkspaceLayout::from_root(workspace).plugins_dir;
    let (target_dir, is_explicit) = match explicit_plugins_dir {
        Some(dir) => (dir.to_path_buf(), true),
        None => (default_dir, false),
    };

    let dir_meta = match fs::symlink_metadata(&target_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if is_explicit {
                checks.push(DoctorCheck {
                    id: "plugins.bundles".to_string(),
                    category: "plugins".to_string(),
                    status: DoctorStatus::Fail,
                    summary: format!(
                        "Configured plugins directory '{}' does not exist",
                        target_dir.display()
                    ),
                    remediation: Some(
                        "Create the plugins directory or omit `--plugins-dir`.".to_string(),
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    id: "plugins.bundles".to_string(),
                    category: "plugins".to_string(),
                    status: DoctorStatus::Pass,
                    summary: "No workspace plugins directory present (0 plugin bundles)"
                        .to_string(),
                    remediation: None,
                });
            }
            return;
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "plugins.bundles".to_string(),
                category: "plugins".to_string(),
                status: DoctorStatus::Fail,
                summary: format!(
                    "Failed to inspect plugins directory '{}': {err}",
                    target_dir.display()
                ),
                remediation: Some("Verify permissions on the plugins directory.".to_string()),
            });
            return;
        }
    };

    if dir_meta.file_type().is_symlink() {
        checks.push(DoctorCheck {
            id: "plugins.bundles".to_string(),
            category: "plugins".to_string(),
            status: DoctorStatus::Fail,
            summary: format!(
                "Refusing symlinked plugins directory '{}'",
                target_dir.display()
            ),
            remediation: Some(
                "Use a regular, non-symlink directory for plugin bundles.".to_string(),
            ),
        });
        return;
    }

    if !dir_meta.is_dir() {
        checks.push(DoctorCheck {
            id: "plugins.bundles".to_string(),
            category: "plugins".to_string(),
            status: DoctorStatus::Fail,
            summary: format!("Plugins path '{}' is not a directory", target_dir.display()),
            remediation: Some(
                "Point `--plugins-dir` to a directory containing plugin bundles.".to_string(),
            ),
        });
        return;
    }

    let read_dir = match fs::read_dir(&target_dir) {
        Ok(rd) => rd,
        Err(err) => {
            checks.push(DoctorCheck {
                id: "plugins.bundles".to_string(),
                category: "plugins".to_string(),
                status: DoctorStatus::Fail,
                summary: format!(
                    "Failed to enumerate plugins directory '{}': {err}",
                    target_dir.display()
                ),
                remediation: Some("Check directory read permissions.".to_string()),
            });
            return;
        }
    };

    let mut entry_paths: Vec<PathBuf> = Vec::new();
    for entry_res in read_dir {
        match entry_res {
            Ok(entry) => entry_paths.push(entry.path()),
            Err(err) => {
                checks.push(DoctorCheck {
                    id: "plugins.bundles".to_string(),
                    category: "plugins".to_string(),
                    status: DoctorStatus::Fail,
                    summary: format!("Failed to read entry inside plugins directory: {err}"),
                    remediation: Some(
                        "Check directory permissions and filesystem health.".to_string(),
                    ),
                });
                return;
            }
        }
    }
    entry_paths.sort();

    let mut inspected_bundles = 0usize;
    let mut truncated = false;
    let mut issues: Vec<String> = Vec::new();

    for entry_path in entry_paths {
        let name = entry_path
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("<unknown>");
        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(err) => {
                issues.push(format!("{name}: failed to stat ({err})"));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            issues.push(format!("{name}: symlinked plugin entry refused"));
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        if inspected_bundles >= MAX_PLUGIN_BUNDLES {
            truncated = true;
            break;
        }
        inspected_bundles += 1;

        for required in ["plugin.yaml", "GUIDE.md"] {
            let file_path = entry_path.join(required);
            match fs::symlink_metadata(&file_path) {
                Ok(file_meta) => {
                    if file_meta.file_type().is_symlink() {
                        issues.push(format!("{name}/{required}: symlink refused"));
                    } else if !file_meta.is_file() {
                        issues.push(format!("{name}/{required}: not a regular file"));
                    } else if required == "plugin.yaml" && file_meta.len() > MAX_CONFIG_FILE_BYTES {
                        issues.push(format!(
                            "{name}/{required}: exceeds {MAX_CONFIG_FILE_BYTES} byte limit"
                        ));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    issues.push(format!("{name}/{required}: missing"));
                }
                Err(err) => {
                    issues.push(format!("{name}/{required}: stat failed ({err})"));
                }
            }
        }
    }

    if !issues.is_empty() {
        checks.push(DoctorCheck {
            id: "plugins.bundles".to_string(),
            category: "plugins".to_string(),
            status: DoctorStatus::Fail,
            summary: format!(
                "Plugin bundle audit failed ({} issue(s) across {} bundle(s)): {}",
                issues.len(),
                inspected_bundles,
                issues.join("; ")
            ),
            remediation: Some(
                "Ensure every plugin subdirectory contains regular, non-symlink `plugin.yaml` and `GUIDE.md` files."
                    .to_string(),
            ),
        });
    } else if truncated {
        checks.push(DoctorCheck {
            id: "plugins.bundles".to_string(),
            category: "plugins".to_string(),
            status: DoctorStatus::Warn,
            summary: format!(
                "Verified first {MAX_PLUGIN_BUNDLES} plugin bundles in '{}'; additional subdirectories were skipped",
                target_dir.display()
            ),
            remediation: Some(format!(
                "Keep installed plugin bundles at or below {MAX_PLUGIN_BUNDLES} entries per directory."
            )),
        });
    } else {
        checks.push(DoctorCheck {
            id: "plugins.bundles".to_string(),
            category: "plugins".to_string(),
            status: DoctorStatus::Pass,
            summary: format!(
                "Plugin bundles healthy ({inspected_bundles} bundle(s) verified in '{}')",
                target_dir.display()
            ),
            remediation: None,
        });
    }
}

fn check_external_tools(path_env: &OsStr, checks: &mut Vec<DoctorCheck>) {
    let search_dirs: Vec<PathBuf> = std::env::split_paths(path_env)
        .filter(|dir| !dir.as_os_str().is_empty())
        .collect();

    for &(tool, install_hint) in EXTERNAL_TOOLS {
        if let Some(found_path) = find_executable_in_dirs(tool, &search_dirs) {
            checks.push(DoctorCheck {
                id: format!("tool.{tool}"),
                category: "tools".to_string(),
                status: DoctorStatus::Pass,
                summary: format!("Found '{tool}' on PATH at {}", found_path.display()),
                remediation: None,
            });
        } else {
            checks.push(DoctorCheck {
                id: format!("tool.{tool}"),
                category: "tools".to_string(),
                status: DoctorStatus::Warn,
                summary: format!("Optional external tool '{tool}' not found on PATH"),
                remediation: Some(install_hint.to_string()),
            });
        }
    }
}

fn find_executable_in_dirs(tool: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        let candidate = dir.join(tool);
        if is_regular_executable(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let win_candidate = dir.join(format!("{tool}.{ext}"));
                if is_regular_executable(&win_candidate) {
                    return Some(win_candidate);
                }
            }
        }
    }
    None
}

fn is_regular_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::init_workspace;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "penta-doctor-unit-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ))
    }

    fn make_finding(id: &str, severity: &str, status: &str) -> FindingRecord {
        FindingRecord {
            id: id.to_string(),
            title: format!("Finding {id}"),
            severity: severity.to_string(),
            vuln_class: "CWE-200".to_string(),
            status: status.to_string(),
            asset_id: None,
            traffic_id: None,
            summary: "test finding".to_string(),
            poc_script: None,
            created_at_ms: 1,
        }
    }

    #[test]
    fn severity_threshold_ordering_and_case_insensitive_parsing() -> Result<(), DoctorError> {
        assert!(SeverityThreshold::Info < SeverityThreshold::Low);
        assert!(SeverityThreshold::Low < SeverityThreshold::Medium);
        assert!(SeverityThreshold::Medium < SeverityThreshold::High);
        assert!(SeverityThreshold::High < SeverityThreshold::Critical);

        assert_eq!(
            "INFO".parse::<SeverityThreshold>()?,
            SeverityThreshold::Info
        );
        assert_eq!("Low".parse::<SeverityThreshold>()?, SeverityThreshold::Low);
        assert_eq!(
            "  MeDiUm ".parse::<SeverityThreshold>()?,
            SeverityThreshold::Medium
        );
        assert_eq!(
            "high".parse::<SeverityThreshold>()?,
            SeverityThreshold::High
        );
        assert_eq!(
            "CRITICAL".parse::<SeverityThreshold>()?,
            SeverityThreshold::Critical
        );
        assert!("severe".parse::<SeverityThreshold>().is_err());
        Ok(())
    }

    #[test]
    fn severity_gate_excludes_resolved_by_default_and_includes_when_requested() {
        let findings = vec![
            make_finding("F-1", "low", "verified"),
            make_finding("F-2", "medium", "candidate"),
            make_finding("F-3", "critical", "fixed"),
            make_finding("F-4", "high", "false_positive"),
            make_finding("F-5", "high", "accepted_risk"),
            make_finding("F-6", "critical", "closed"),
        ];

        let clean = evaluate_severity_gate(&findings, SeverityThreshold::High, false);
        assert!(!clean.breached);
        assert_eq!(clean.breaching_count, 0);
        assert_eq!(clean.exit_code, 0);
        assert_eq!(clean.evaluated_findings, 2);
        assert_eq!(clean.excluded_resolved, 4);
        assert_eq!(clean.max_open_severity.as_deref(), Some("medium"));

        let breached = evaluate_severity_gate(&findings, SeverityThreshold::High, true);
        assert!(breached.breached);
        assert_eq!(breached.breaching_count, 4);
        assert_eq!(breached.exit_code, 2);
        assert_eq!(breached.evaluated_findings, 6);
        assert_eq!(breached.excluded_resolved, 0);
        assert_eq!(breached.max_open_severity.as_deref(), Some("critical"));
    }

    #[test]
    fn doctor_validates_plugin_bundles_and_rejects_broken_bundles()
    -> Result<(), Box<dyn std::error::Error>> {
        let ws = temp_dir("plugins");
        let layout = init_workspace(&ws, "plugin-ws", &["127.0.0.1".to_string()])?;
        let _store = WorkspaceStore::open(&layout.db_file)?;

        let good_bundle = layout.plugins_dir.join("good-plugin");
        fs::create_dir_all(&good_bundle)?;
        fs::write(good_bundle.join("plugin.yaml"), "apiVersion: penta/v1\n")?;
        fs::write(good_bundle.join("GUIDE.md"), "# Guide\n")?;

        let report = run_doctor_diagnostics(&DoctorOptions {
            workspace_dir: ws.clone(),
            plugins_dir: None,
            path_env: Some(OsString::new()),
        });
        let plugin_check = report
            .checks
            .iter()
            .find(|c| c.id == "plugins.bundles")
            .ok_or("missing plugins.bundles check")?;
        assert_eq!(plugin_check.status, DoctorStatus::Pass);

        // Add an incomplete bundle missing GUIDE.md
        let bad_bundle = layout.plugins_dir.join("missing-guide");
        fs::create_dir_all(&bad_bundle)?;
        fs::write(bad_bundle.join("plugin.yaml"), "apiVersion: penta/v1\n")?;

        let report2 = run_doctor_diagnostics(&DoctorOptions {
            workspace_dir: ws.clone(),
            plugins_dir: None,
            path_env: Some(OsString::new()),
        });
        let plugin_check2 = report2
            .checks
            .iter()
            .find(|c| c.id == "plugins.bundles")
            .ok_or("missing plugins.bundles check")?;
        assert_eq!(plugin_check2.status, DoctorStatus::Fail);
        assert!(plugin_check2.summary.contains("GUIDE.md"));

        let _ = fs::remove_dir_all(&ws);
        Ok(())
    }
}

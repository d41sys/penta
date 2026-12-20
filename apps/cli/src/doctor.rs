//! Offline workspace diagnostics (`penta doctor`) and CI severity exit-code gate (`penta gate`).
//!
//! All diagnostics are strictly offline, read-only, symlink-safe, and spawn ZERO subprocesses.
//! The user's `workspace.sqlite` is NEVER opened read-write or mutated: schema presence is
//! verified via a read-only SQLite 3 Page-1 + WAL B-tree inspector, and `WorkspaceStore` queries
//! run exclusively against an ephemeral private (`0o700`/`0o600`) snapshot copy.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use domain::{
    FindingLane, FindingRecord, RESOLVED_FINDING_STATUSES, WorkspaceLayout, WorkspaceStore,
    load_manifest,
};
use protect::{ScanSurface, SecretScanner};
use serde_json::{Value, json};

/// Maximum `penta.yaml` or `plugin.yaml` size inspected by `penta doctor` (256 KiB).
pub const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;

/// Maximum number of plugin bundle subdirectories inspected in a single doctor pass.
pub const MAX_PLUGIN_BUNDLES: usize = 128;

/// Standard SQLite 3 database header prefix (16 bytes).
const SQLITE3_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Required Penta core tables that must already exist in `sqlite_schema`.
const REQUIRED_PENTA_TABLES: &[&str] = &[
    "schema_migrations",
    "findings",
    "assets",
    "traffic_exchanges",
];

/// Upper bound on B-tree pages traversed while reading `sqlite_schema`.
const MAX_SCHEMA_BTREE_PAGES: usize = 256;

/// Upper bound on WAL frames scanned while overlaying committed Page-1/schema frames.
const MAX_WAL_FRAMES: usize = 262_144;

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

/// Which findings the CI gate counts by lane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, ValueEnum)]
pub enum GateLane {
    /// Every finding, whatever its lane (the gate's behaviour before lanes existed).
    #[default]
    Any,
    /// Only findings proven exploitable ("no exploit, no report").
    Exploited,
}

impl GateLane {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Exploited => "exploited",
        }
    }

    const fn admits(self, lane: FindingLane) -> bool {
        match self {
            Self::Any => true,
            Self::Exploited => matches!(lane, FindingLane::Exploited),
        }
    }
}

/// A workspace finding with its lane, as the gate reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFinding {
    pub record: FindingRecord,
    pub lane: FindingLane,
}

/// Every finding in `store` with its lane.
pub fn gate_findings_from_store(store: &WorkspaceStore) -> Result<Vec<GateFinding>, DoctorError> {
    let lanes: HashMap<String, FindingLane> = store
        .list_finding_lifecycles()
        .map_err(|err| DoctorError::StoreError(err.to_string()))?
        .into_iter()
        .map(|l| (l.finding_id, l.lane))
        .collect();
    Ok(store
        .list_findings()
        .map_err(|err| DoctorError::StoreError(err.to_string()))?
        .into_iter()
        .map(|record| GateFinding {
            lane: lanes.get(&record.id).copied().unwrap_or_default(),
            record,
        })
        .collect())
}

/// What else narrows the findings a gate counts, beyond the lane and resolved status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateFilter {
    /// Count only these severities; empty counts every severity.
    pub severities: Vec<SeverityThreshold>,
    /// Count only findings a fix exists for: a package finding that names a fixed version.
    /// A finding that does not say (a misconfiguration, a code finding) has no fix to apply.
    pub fixable_only: bool,
}

impl GateFilter {
    /// A severity list that holds nothing at or above the threshold can never fail the gate:
    /// that is a typo, not a request, so it is refused instead of passing silently.
    ///
    /// # Errors
    /// The message names the list and the threshold.
    pub fn check_against(&self, threshold: SeverityThreshold) -> Result<(), String> {
        if !self.severities.is_empty() && self.severities.iter().all(|s| *s < threshold) {
            let listed: Vec<&str> = self.severities.iter().map(|s| s.as_str()).collect();
            return Err(format!(
                "--severity {} has nothing at or above --fail-on {}, so the gate could never fail",
                listed.join(","),
                threshold.as_str()
            ));
        }
        Ok(())
    }

    fn admits(&self, finding: &FindingRecord) -> bool {
        if !self.severities.is_empty() {
            match SeverityThreshold::parse_str(&finding.severity) {
                Ok(sev) if self.severities.contains(&sev) => {}
                _ => return false,
            }
        }
        !self.fixable_only || finding_is_fixable(&finding.summary)
    }
}

/// Whether the summary of a finding names a version that fixes it: the `[fix: X]` marker the
/// package scanners write, or the `fixed=X` of a trivy summary that predates the marker.
#[must_use]
pub fn finding_is_fixable(summary: &str) -> bool {
    if let Some(fix) = domain::supply::fix_version(summary) {
        return fix.is_some();
    }
    summary
        .split("fixed=")
        .nth(1)
        .and_then(|rest| rest.split([',', ')', ' ']).next())
        .is_some_and(|v| !v.is_empty() && v != "none")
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
    pub lane: GateLane,
    pub total_findings: usize,
    pub evaluated_findings: usize,
    pub excluded_resolved: usize,
    pub excluded_by_lane: usize,
    pub excluded_by_filter: usize,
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
            "lane": self.lane.as_str(),
            "total_findings": self.total_findings,
            "evaluated_findings": self.evaluated_findings,
            "excluded_resolved": self.excluded_resolved,
            "excluded_by_lane": self.excluded_by_lane,
            "excluded_by_filter": self.excluded_by_filter,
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
            "Severity gate {verdict} (threshold={}, include_resolved={}, lane={}, evaluated={}/{}, excluded_resolved={}, excluded_by_lane={}, excluded_by_filter={}, breaching={}, max_open_severity={}, exit_code={})\n  counts: critical={} high={} medium={} low={} info={} unknown={}",
            self.threshold.as_str(),
            self.include_resolved,
            self.lane.as_str(),
            self.evaluated_findings,
            self.total_findings,
            self.excluded_resolved,
            self.excluded_by_lane,
            self.excluded_by_filter,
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
    RESOLVED_FINDING_STATUSES.contains(&status.trim().to_ascii_lowercase().as_str())
}

/// Evaluate workspace findings against a CI severity gate threshold.
///
/// Findings outside `lane` are left out first, then those `filter` does not admit. Resolved findings (`fixed`, `false_positive`,
/// `accepted_risk`, `closed`, `resolved`, `duplicate`, `ignored`) are excluded unless
/// `include_resolved` is `true`. Returns `exit_code == 0` when clean and `exit_code == 2` when
/// breached.
#[must_use]
pub fn evaluate_severity_gate(
    findings: &[GateFinding],
    threshold: SeverityThreshold,
    include_resolved: bool,
    lane: GateLane,
    filter: &GateFilter,
) -> SeverityGateReport {
    let mut counts = SeverityCounts::default();
    let mut evaluated_findings = 0usize;
    let mut excluded_resolved = 0usize;
    let mut excluded_by_lane = 0usize;
    let mut excluded_by_filter = 0usize;
    let mut breaching_finding_ids = Vec::new();
    let mut max_sev: Option<SeverityThreshold> = None;

    for gate_finding in findings {
        if !lane.admits(gate_finding.lane) {
            excluded_by_lane += 1;
            continue;
        }
        let finding = &gate_finding.record;
        if !filter.admits(finding) {
            excluded_by_filter += 1;
            continue;
        }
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
        lane,
        total_findings: findings.len(),
        evaluated_findings,
        excluded_resolved,
        excluded_by_lane,
        excluded_by_filter,
        counts,
        breached,
        breaching_count,
        breaching_finding_ids,
        max_open_severity: max_sev.map(|s| s.as_str().to_string()),
        exit_code,
    }
}

/// Validate that `workspace` is a regular non-symlink directory and that `workspace.sqlite`
/// (along with any `-wal`/`-shm` sidecars) is a regular non-symlink SQLite 3 database containing
/// Penta's core tables, without modifying any file on disk.
pub fn validate_workspace_and_sqlite(workspace: &Path) -> Result<(), DoctorError> {
    validate_workspace_dir(workspace)?;
    let layout = WorkspaceLayout::from_root(workspace);
    let _meta = validate_sqlite_file_no_symlink(&layout.db_file)?;
    verify_penta_sqlite_schema_readonly(&layout.db_file)?;
    Ok(())
}

/// Load findings from a workspace SQLite ledger strictly read-only, without opening or modifying
/// the user's `workspace.sqlite` for writing.
///
/// Refuses symlinked workspace directories, symlinked `workspace.sqlite` (and `-wal`/`-shm`),
/// missing databases, non-SQLite files, and foreign non-Penta SQLite databases. Supports `0o400`
/// read-only and `DELETE`-mode databases without mutating a single byte on disk.
pub fn load_findings_for_gate(workspace: &Path) -> Result<Vec<GateFinding>, DoctorError> {
    validate_workspace_dir(workspace)?;
    let layout = WorkspaceLayout::from_root(workspace);
    let _meta = validate_sqlite_file_no_symlink(&layout.db_file)?;
    verify_penta_sqlite_schema_readonly(&layout.db_file)?;
    let (_migrations, findings) = inspect_sqlite_via_ephemeral_snapshot(&layout.db_file)?;
    Ok(findings)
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

#[derive(Debug)]
struct EphemeralPrivateDir {
    path: PathBuf,
}

impl EphemeralPrivateDir {
    fn create(prefix: &str) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let base = std::env::temp_dir();

        for _ in 0..32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("penta-{prefix}-{pid}-{nanos}-{seq}"));
            match create_private_dir_exclusive(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!(
                        "failed to create ephemeral directory '{}': {err}",
                        candidate.display()
                    ));
                }
            }
        }
        Err("failed to allocate unique ephemeral directory".to_string())
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralPrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_private_dir_exclusive(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn create_private_file_exclusive(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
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

fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = db_path.as_os_str().to_os_string();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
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

    // Refuse symlinked SQLite WAL/SHM/journal sidecar files before any read or copy.
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar_path = sqlite_sidecar_path(db_path, suffix);
        if let Ok(sidecar_meta) = fs::symlink_metadata(&sidecar_path) {
            if sidecar_meta.file_type().is_symlink() {
                return Err(DoctorError::InvalidDatabase {
                    path: sidecar_path,
                    reason: format!("refusing symlinked SQLite sidecar file ({suffix})"),
                });
            }
            if !sidecar_meta.is_file() {
                return Err(DoctorError::InvalidDatabase {
                    path: sidecar_path,
                    reason: format!("SQLite sidecar ({suffix}) is not a regular file"),
                });
            }
        }
    }

    // Verify 100-byte SQLite 3 header using O_NOFOLLOW strictly read-only.
    let mut file =
        open_regular_file_no_symlink(db_path).map_err(|err| DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!("failed to open workspace.sqlite safely: {err}"),
        })?;
    let mut header = [0u8; 100];
    let n =
        read_exact_or_eof(&mut file, &mut header).map_err(|err| DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!("failed to read SQLite header: {err}"),
        })?;
    if n < 100 || &header[..16] != SQLITE3_HEADER_MAGIC {
        return Err(DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: "file does not start with a valid SQLite 3 header".to_string(),
        });
    }
    let _ = parse_sqlite_header_geometry(&header, db_path)?;

    Ok(meta)
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

fn parse_sqlite_header_geometry(
    header: &[u8; 100],
    db_path: &Path,
) -> Result<(usize, usize), DoctorError> {
    let raw_page_size = u16::from_be_bytes([header[16], header[17]]);
    let page_size: usize = if raw_page_size == 1 {
        65_536
    } else {
        usize::from(raw_page_size)
    };
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!("invalid SQLite page size ({page_size})"),
        });
    }
    let reserved = usize::from(header[20]);
    let usable_size = page_size.saturating_sub(reserved);
    if usable_size < 480 {
        return Err(DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!("invalid SQLite usable page size ({usable_size})"),
        });
    }
    Ok((page_size, usable_size))
}

fn wal_checksum(data: &[u8], s0: u32, s1: u32, big_endian: bool) -> (u32, u32) {
    let mut a = s0;
    let mut b = s1;
    for chunk in data.as_chunks::<8>().0 {
        let x0 = if big_endian {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        let x1 = if big_endian {
            u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        } else {
            u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        };
        a = a.wrapping_add(x0).wrapping_add(b);
        b = b.wrapping_add(x1).wrapping_add(a);
    }
    (a, b)
}

/// Build an index of latest committed WAL page payload offsets without loading the WAL into RAM.
fn index_committed_wal_pages(
    wal_file: &mut fs::File,
    expected_page_size: usize,
) -> io::Result<HashMap<u32, u64>> {
    let mut hdr = [0u8; 32];
    if read_exact_or_eof(wal_file, &mut hdr)? < 32 {
        return Ok(HashMap::new());
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let big_endian_cksum = match magic {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return Ok(HashMap::new()),
    };
    let version = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let wal_page_size =
        usize::try_from(u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])).unwrap_or(0);
    if version != 3_007_000 || wal_page_size != expected_page_size {
        return Ok(HashMap::new());
    }
    let salt1 = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let salt2 = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let hdr_cksum1 = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let hdr_cksum2 = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);

    let (calc_s0, calc_s1) = wal_checksum(&hdr[..24], 0, 0, big_endian_cksum);
    if calc_s0 != hdr_cksum1 || calc_s1 != hdr_cksum2 {
        return Ok(HashMap::new());
    }

    let mut s0 = calc_s0;
    let mut s1 = calc_s1;
    let mut committed: HashMap<u32, u64> = HashMap::new();
    let mut pending: Vec<(u32, u64)> = Vec::new();
    let mut frame_hdr = [0u8; 24];
    let mut page_buf = vec![0u8; expected_page_size];
    let mut offset: u64 = 32;

    for _ in 0..MAX_WAL_FRAMES {
        if read_exact_or_eof(wal_file, &mut frame_hdr)? < 24 {
            break;
        }
        let page_no = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        let db_size_after_commit =
            u32::from_be_bytes([frame_hdr[4], frame_hdr[5], frame_hdr[6], frame_hdr[7]]);
        let f_salt1 =
            u32::from_be_bytes([frame_hdr[8], frame_hdr[9], frame_hdr[10], frame_hdr[11]]);
        let f_salt2 =
            u32::from_be_bytes([frame_hdr[12], frame_hdr[13], frame_hdr[14], frame_hdr[15]]);
        let f_cksum1 =
            u32::from_be_bytes([frame_hdr[16], frame_hdr[17], frame_hdr[18], frame_hdr[19]]);
        let f_cksum2 =
            u32::from_be_bytes([frame_hdr[20], frame_hdr[21], frame_hdr[22], frame_hdr[23]]);

        if page_no == 0 || f_salt1 != salt1 || f_salt2 != salt2 {
            break;
        }
        if read_exact_or_eof(wal_file, &mut page_buf)? < expected_page_size {
            break;
        }

        let (ns0, ns1) = wal_checksum(&frame_hdr[..8], s0, s1, big_endian_cksum);
        let (ns0, ns1) = wal_checksum(&page_buf, ns0, ns1, big_endian_cksum);
        if ns0 != f_cksum1 || ns1 != f_cksum2 {
            break;
        }
        s0 = ns0;
        s1 = ns1;

        let payload_offset = offset.saturating_add(24);
        pending.push((page_no, payload_offset));
        if db_size_after_commit > 0 {
            for (pno, off) in pending.drain(..) {
                committed.insert(pno, off);
            }
        }
        offset = payload_offset.saturating_add(expected_page_size as u64);
    }

    Ok(committed)
}

fn read_sqlite_page(
    db_file: &mut fs::File,
    mut wal_file: Option<&mut fs::File>,
    wal_pages: &HashMap<u32, u64>,
    page_no: u32,
    page_size: usize,
) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; page_size];
    if let Some(&wal_offset) = wal_pages.get(&page_no)
        && let Some(wf) = wal_file.as_mut()
    {
        wf.seek(SeekFrom::Start(wal_offset))?;
        wf.read_exact(&mut buf)?;
        return Ok(buf);
    }
    let page_index = u64::from(page_no.checked_sub(1).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid SQLite page number 0")
    })?);
    let file_offset = page_index
        .checked_mul(page_size as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SQLite page offset overflow"))?;
    db_file.seek(SeekFrom::Start(file_offset))?;
    db_file.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_sqlite_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (idx, &byte) in buf.iter().take(9).enumerate() {
        if idx == 8 {
            value = (value << 8) | u64::from(byte);
            return Some((value, 9));
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some((value, idx + 1));
        }
    }
    None
}

fn serial_type_len(st: u64) -> Option<usize> {
    match st {
        0 | 8 | 9 => Some(0),
        1 => Some(1),
        2 => Some(2),
        3 => Some(3),
        4 => Some(4),
        5 => Some(6),
        6 | 7 => Some(8),
        10 | 11 => None,
        n => usize::try_from((n - 12) / 2).ok(),
    }
}

const fn is_text_serial_type(st: u64) -> bool {
    st >= 13 && (st & 1) == 1
}

/// Parse `(type, name)` from a `sqlite_schema` leaf cell record payload.
fn parse_sqlite_schema_table_name(payload: &[u8]) -> Option<String> {
    let (hdr_len_u64, hdr_varint_len) = read_sqlite_varint(payload)?;
    let hdr_len = usize::try_from(hdr_len_u64).ok()?;
    if hdr_len < hdr_varint_len || hdr_len > payload.len() {
        return None;
    }

    let hdr = &payload[hdr_varint_len..hdr_len];
    let (st0, n0) = read_sqlite_varint(hdr)?;
    let (st1, _n1) = read_sqlite_varint(hdr.get(n0..)?)?;

    if !is_text_serial_type(st0) || !is_text_serial_type(st1) {
        return None;
    }
    let len0 = serial_type_len(st0)?;
    let len1 = serial_type_len(st1)?;

    let body = payload.get(hdr_len..)?;
    let col0 = body.get(..len0)?;
    if col0 != b"table" {
        return None;
    }
    let end1 = len0.checked_add(len1)?;
    let col1 = body.get(len0..end1)?;
    std::str::from_utf8(col1).ok().map(ToString::to_string)
}

/// Strictly read-only, bounded SQLite 3 `sqlite_schema` (Page 1 + WAL) table-name inspector.
fn read_sqlite_schema_tables_readonly(db_path: &Path) -> Result<BTreeSet<String>, DoctorError> {
    let mut db_file =
        open_regular_file_no_symlink(db_path).map_err(|err| DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!("failed to open workspace.sqlite read-only: {err}"),
        })?;
    let mut header = [0u8; 100];
    if read_exact_or_eof(&mut db_file, &mut header).map_err(|err| DoctorError::InvalidDatabase {
        path: db_path.to_path_buf(),
        reason: format!("failed to read SQLite header: {err}"),
    })? < 100
        || &header[..16] != SQLITE3_HEADER_MAGIC
    {
        return Err(DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: "file does not start with a valid SQLite 3 header".to_string(),
        });
    }
    let (page_size, usable_size) = parse_sqlite_header_geometry(&header, db_path)?;

    let wal_path = sqlite_sidecar_path(db_path, "-wal");
    let mut wal_file = match open_regular_file_no_symlink(&wal_path) {
        Ok(f) => Some(f),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(DoctorError::InvalidDatabase {
                path: wal_path,
                reason: format!("failed to open SQLite WAL sidecar safely: {err}"),
            });
        }
    };
    let wal_pages = match wal_file.as_mut() {
        Some(wf) => index_committed_wal_pages(wf, page_size).map_err(|err| {
            DoctorError::InvalidDatabase {
                path: db_path.to_path_buf(),
                reason: format!("failed to scan SQLite WAL frames: {err}"),
            }
        })?,
        None => HashMap::new(),
    };

    let mut tables = BTreeSet::new();
    let mut stack = vec![1u32];
    let mut visited = BTreeSet::new();

    while let Some(page_no) = stack.pop() {
        if !visited.insert(page_no) {
            continue;
        }
        if visited.len() > MAX_SCHEMA_BTREE_PAGES {
            return Err(DoctorError::InvalidDatabase {
                path: db_path.to_path_buf(),
                reason: format!(
                    "sqlite_schema B-tree exceeded {MAX_SCHEMA_BTREE_PAGES} page bound"
                ),
            });
        }

        let page = read_sqlite_page(
            &mut db_file,
            wal_file.as_mut(),
            &wal_pages,
            page_no,
            page_size,
        )
        .map_err(|err| DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!("failed to read SQLite page {page_no}: {err}"),
        })?;

        let hdr_off = if page_no == 1 { 100usize } else { 0usize };
        let Some(&page_type) = page.get(hdr_off) else {
            return Err(DoctorError::InvalidDatabase {
                path: db_path.to_path_buf(),
                reason: format!("truncated SQLite B-tree page {page_no}"),
            });
        };
        let cell_count = usize::from(u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]));

        match page_type {
            0x0d => {
                // Leaf table B-tree page
                let ptr_start = hdr_off + 8;
                let max_local = usable_size.saturating_sub(35);
                let min_local = ((usable_size.saturating_sub(12)) * 32 / 255).saturating_sub(23);
                let denom = usable_size.saturating_sub(4).max(1);

                for idx in 0..cell_count {
                    let ptr_off = ptr_start.saturating_add(idx.saturating_mul(2));
                    let Some(ptr_bytes) = page.get(ptr_off..ptr_off + 2) else {
                        break;
                    };
                    let cell_off = usize::from(u16::from_be_bytes([ptr_bytes[0], ptr_bytes[1]]));
                    let Some(cell_slice) = page.get(cell_off..usable_size) else {
                        continue;
                    };
                    let Some((payload_size_u64, n_payload)) = read_sqlite_varint(cell_slice) else {
                        continue;
                    };
                    let Some(after_payload_len) = cell_slice.get(n_payload..) else {
                        continue;
                    };
                    let Some((_rowid, n_rowid)) = read_sqlite_varint(after_payload_len) else {
                        continue;
                    };
                    let Some(record_start) = after_payload_len.get(n_rowid..) else {
                        continue;
                    };
                    let payload_size = usize::try_from(payload_size_u64).unwrap_or(usize::MAX);
                    let inline_len = if payload_size <= max_local {
                        payload_size
                    } else {
                        let k = min_local + ((payload_size.saturating_sub(min_local)) % denom);
                        if k <= max_local { k } else { min_local }
                    };
                    let actual_len = inline_len.min(record_start.len());
                    if let Some(table_name) =
                        parse_sqlite_schema_table_name(&record_start[..actual_len])
                    {
                        tables.insert(table_name);
                    }
                }
            }
            0x05 => {
                // Interior table B-tree page
                let Some(right_bytes) = page.get(hdr_off + 8..hdr_off + 12) else {
                    return Err(DoctorError::InvalidDatabase {
                        path: db_path.to_path_buf(),
                        reason: format!("truncated SQLite interior page {page_no}"),
                    });
                };
                let rightmost_child = u32::from_be_bytes([
                    right_bytes[0],
                    right_bytes[1],
                    right_bytes[2],
                    right_bytes[3],
                ]);
                if rightmost_child != 0 {
                    stack.push(rightmost_child);
                }
                let ptr_start = hdr_off + 12;
                for idx in (0..cell_count).rev() {
                    let ptr_off = ptr_start.saturating_add(idx.saturating_mul(2));
                    let Some(ptr_bytes) = page.get(ptr_off..ptr_off + 2) else {
                        break;
                    };
                    let cell_off = usize::from(u16::from_be_bytes([ptr_bytes[0], ptr_bytes[1]]));
                    let Some(child_bytes) = page.get(cell_off..cell_off + 4) else {
                        continue;
                    };
                    let left_child = u32::from_be_bytes([
                        child_bytes[0],
                        child_bytes[1],
                        child_bytes[2],
                        child_bytes[3],
                    ]);
                    if left_child != 0 {
                        stack.push(left_child);
                    }
                }
            }
            other => {
                return Err(DoctorError::InvalidDatabase {
                    path: db_path.to_path_buf(),
                    reason: format!(
                        "unexpected SQLite B-tree page type 0x{other:02x} on sqlite_schema page {page_no}"
                    ),
                });
            }
        }
    }

    Ok(tables)
}

fn verify_penta_sqlite_schema_readonly(db_path: &Path) -> Result<(), DoctorError> {
    let tables = read_sqlite_schema_tables_readonly(db_path)?;
    let missing: Vec<&str> = REQUIRED_PENTA_TABLES
        .iter()
        .copied()
        .filter(|tbl| !tables.contains(*tbl))
        .collect();
    if !missing.is_empty() {
        return Err(DoctorError::InvalidDatabase {
            path: db_path.to_path_buf(),
            reason: format!(
                "not a Penta workspace database (missing required table(s): {})",
                missing.join(", ")
            ),
        });
    }
    Ok(())
}

/// Copy `workspace.sqlite` (and optional non-symlink `-wal`) into a private `0o700` ephemeral
/// directory (`0o600` writable copy) and run `WorkspaceStore` read queries solely on the snapshot.
fn inspect_sqlite_via_ephemeral_snapshot(
    db_path: &Path,
) -> Result<(Vec<String>, Vec<GateFinding>), DoctorError> {
    let snapshot_dir = EphemeralPrivateDir::create("doctor-db").map_err(DoctorError::StoreError)?;
    let snapshot_db = snapshot_dir.path().join("workspace.sqlite");

    {
        let mut src =
            open_regular_file_no_symlink(db_path).map_err(|err| DoctorError::InvalidDatabase {
                path: db_path.to_path_buf(),
                reason: format!("failed to read workspace.sqlite for snapshot: {err}"),
            })?;
        let mut dst = create_private_file_exclusive(&snapshot_db).map_err(|err| {
            DoctorError::StoreError(format!("failed to create ephemeral DB snapshot: {err}"))
        })?;
        io::copy(&mut src, &mut dst).map_err(|err| {
            DoctorError::StoreError(format!("failed to copy workspace.sqlite snapshot: {err}"))
        })?;
        dst.flush().map_err(|err| {
            DoctorError::StoreError(format!("failed to flush workspace.sqlite snapshot: {err}"))
        })?;
    }

    let wal_path = sqlite_sidecar_path(db_path, "-wal");
    match open_regular_file_no_symlink(&wal_path) {
        Ok(mut wal_src) => {
            let snapshot_wal = snapshot_dir.path().join("workspace.sqlite-wal");
            let mut wal_dst = create_private_file_exclusive(&snapshot_wal).map_err(|err| {
                DoctorError::StoreError(format!("failed to create ephemeral WAL snapshot: {err}"))
            })?;
            io::copy(&mut wal_src, &mut wal_dst).map_err(|err| {
                DoctorError::StoreError(format!("failed to copy SQLite WAL snapshot: {err}"))
            })?;
            wal_dst.flush().map_err(|err| {
                DoctorError::StoreError(format!("failed to flush SQLite WAL snapshot: {err}"))
            })?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(DoctorError::InvalidDatabase {
                path: wal_path,
                reason: format!("failed to open SQLite WAL sidecar for snapshot: {err}"),
            });
        }
    }

    let store = WorkspaceStore::open(&snapshot_db)
        .map_err(|err| DoctorError::StoreError(err.to_string()))?;
    let migrations = store
        .applied_migrations()
        .map_err(|err| DoctorError::StoreError(err.to_string()))?;
    let findings = gate_findings_from_store(&store)?;
    drop(store);
    drop(snapshot_dir);
    Ok((migrations, findings))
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

    if let Err(err) = verify_penta_sqlite_schema_readonly(&layout.db_file) {
        checks.push(DoctorCheck {
            id: "sqlite.database".to_string(),
            category: "database".to_string(),
            status: DoctorStatus::Fail,
            summary: err.to_string(),
            remediation: Some(format!(
                "Ensure '{}' is a genuine Penta workspace database created by `penta init` (refusing to migrate foreign SQLite files).",
                layout.db_file.display()
            )),
        });
        return;
    }

    match inspect_sqlite_via_ephemeral_snapshot(&layout.db_file) {
        Ok((migrations, findings)) => {
            checks.push(DoctorCheck {
                id: "sqlite.database".to_string(),
                category: "database".to_string(),
                status: DoctorStatus::Pass,
                summary: format!(
                    "SQLite ledger healthy ({} migration(s) verified, {} finding(s) stored; read-only snapshot check)",
                    migrations.len(),
                    findings.len()
                ),
                remediation: None,
            });
        }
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

/// Parse an already-read bounded `penta.yaml` buffer via a private `0o700`/`0o600` temp directory
/// so `domain::load_manifest` NEVER re-opens the live workspace file (eliminating TOCTOU).
fn parse_manifest_from_bounded_str(raw: &str) -> Result<domain::WorkspaceManifest, String> {
    let tmp = EphemeralPrivateDir::create("doctor-cfg")?;
    let tmp_yaml = tmp.path().join("penta.yaml");
    {
        let mut f = create_private_file_exclusive(&tmp_yaml)
            .map_err(|e| format!("failed to stage bounded config for parsing: {e}"))?;
        f.write_all(raw.as_bytes())
            .map_err(|e| format!("failed to write staged config for parsing: {e}"))?;
        f.flush()
            .map_err(|e| format!("failed to flush staged config for parsing: {e}"))?;
    }
    let tmp_layout = WorkspaceLayout::from_root(tmp.path());
    load_manifest(&tmp_layout).map_err(|e| e.to_string())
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

    // Always run secret/PII hygiene scan on the bounded buffer before reporting any manifest data.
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

    // Parse YAML strictly from the already-read bounded buffer (zero TOCTOU re-open) and redact
    // manifest.name so plaintext secrets placed in `name:` can never leak into stdout/JSON.
    match parse_manifest_from_bounded_str(&raw) {
        Ok(manifest) => {
            let (redacted_name, name_redactions) = scanner.redact_text_for_export(&manifest.name);
            let safe_name = if !secret_hits.is_empty() || name_redactions > 0 {
                "<redacted>"
            } else {
                redacted_name.as_str()
            };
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
                        "penta.yaml parsed (name='{safe_name}', scope.allow=0 [fail-closed], {passive_posture})"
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
                        "penta.yaml valid (name='{safe_name}', scope.allow={}, {passive_posture})",
                        manifest.scope.allow.len()
                    ),
                    remediation: None,
                });
            }
        }
        Err(err) => {
            let summary = if secret_hits.is_empty() {
                let (redacted_err, _) = scanner.redact_text_for_export(&err);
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::init_workspace;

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
        let findings: Vec<GateFinding> = [
            make_finding("F-1", "low", "verified"),
            make_finding("F-2", "medium", "candidate"),
            make_finding("F-3", "critical", "fixed"),
            make_finding("F-4", "high", "false_positive"),
            make_finding("F-5", "high", "accepted_risk"),
            make_finding("F-6", "critical", "closed"),
        ]
        .into_iter()
        .map(|record| GateFinding {
            record,
            lane: FindingLane::Candidate,
        })
        .collect();

        let clean = evaluate_severity_gate(
            &findings,
            SeverityThreshold::High,
            false,
            GateLane::Any,
            &GateFilter::default(),
        );
        assert!(!clean.breached);
        assert_eq!(clean.breaching_count, 0);
        assert_eq!(clean.exit_code, 0);
        assert_eq!(clean.evaluated_findings, 2);
        assert_eq!(clean.excluded_resolved, 4);
        assert_eq!(clean.max_open_severity.as_deref(), Some("medium"));

        let breached = evaluate_severity_gate(
            &findings,
            SeverityThreshold::High,
            true,
            GateLane::Any,
            &GateFilter::default(),
        );
        assert!(breached.breached);
        assert_eq!(breached.breaching_count, 4);
        assert_eq!(breached.exit_code, 2);
        assert_eq!(breached.evaluated_findings, 6);
        assert_eq!(breached.excluded_resolved, 0);
        assert_eq!(breached.max_open_severity.as_deref(), Some("critical"));
    }

    #[test]
    fn severity_gate_with_lane_exploited_counts_only_exploited_findings() {
        let gf = |id: &str, sev: &str, status: &str, lane: FindingLane| GateFinding {
            record: make_finding(id, sev, status),
            lane,
        };
        let findings = vec![
            gf("F-cand", "critical", "candidate", FindingLane::Candidate),
            gf("F-ref", "high", "candidate", FindingLane::Refuted),
            gf("F-low", "low", "verified", FindingLane::Exploited),
            gf("F-fixed", "critical", "fixed", FindingLane::Exploited),
        ];
        let any = evaluate_severity_gate(
            &findings,
            SeverityThreshold::High,
            false,
            GateLane::Any,
            &GateFilter::default(),
        );
        assert!(
            any.breached,
            "today's behaviour: the critical candidate breaches"
        );
        assert_eq!(any.excluded_by_lane, 0);

        let exploited = evaluate_severity_gate(
            &findings,
            SeverityThreshold::High,
            false,
            GateLane::Exploited,
            &GateFilter::default(),
        );
        assert!(!exploited.breached);
        assert_eq!(exploited.excluded_by_lane, 2);
        assert_eq!(exploited.excluded_resolved, 1);
        assert_eq!(exploited.evaluated_findings, 1);
        assert_eq!(exploited.to_json()["lane"], "exploited");

        let low = evaluate_severity_gate(
            &findings,
            SeverityThreshold::Low,
            false,
            GateLane::Exploited,
            &GateFilter::default(),
        );
        assert_eq!(low.breaching_finding_ids, ["F-low"]);
    }

    #[test]
    fn severity_gate_filters_by_severity_list_and_by_whether_a_fix_exists() {
        let with_summary = |id: &str, sev: &str, summary: &str| GateFinding {
            record: FindingRecord {
                summary: summary.to_string(),
                ..make_finding(id, sev, "candidate")
            },
            lane: FindingLane::Candidate,
        };
        let findings = vec![
            with_summary("crit-fix", "critical", "pkg a. [fix: 2.0.1]"),
            with_summary("crit-nofix", "critical", "pkg b. [fix: none]"),
            with_summary("high-fix", "high", "pkg c. [fix: 1.4.0]"),
            with_summary(
                "med-legacy",
                "medium",
                "installed=1.0, fixed=1.1) on target",
            ),
            with_summary("med-code", "medium", "a code finding"),
        ];
        let run = |filter: GateFilter, threshold| {
            evaluate_severity_gate(&findings, threshold, false, GateLane::Any, &filter)
        };

        let fixable = run(
            GateFilter {
                severities: Vec::new(),
                fixable_only: true,
            },
            SeverityThreshold::Info,
        );
        assert_eq!(
            fixable.breaching_finding_ids,
            ["crit-fix", "high-fix", "med-legacy"]
        );
        assert_eq!(fixable.excluded_by_filter, 2);

        let criticals = run(
            GateFilter {
                severities: vec![SeverityThreshold::Critical],
                fixable_only: false,
            },
            SeverityThreshold::Info,
        );
        assert_eq!(criticals.breaching_finding_ids, ["crit-fix", "crit-nofix"]);
        assert_eq!(criticals.excluded_by_filter, 3);

        // Both together: a fixable critical only.
        let both = run(
            GateFilter {
                severities: vec![SeverityThreshold::Critical],
                fixable_only: true,
            },
            SeverityThreshold::High,
        );
        assert_eq!(both.breaching_finding_ids, ["crit-fix"]);
        assert_eq!(both.to_json()["excluded_by_filter"], 4);

        // A severity list that does not reach the threshold could never fail: refused.
        let lows_only = GateFilter {
            severities: vec![SeverityThreshold::Medium, SeverityThreshold::Low],
            fixable_only: false,
        };
        let refused = lows_only.check_against(SeverityThreshold::High);
        assert!(
            refused.is_err_and(|m| m.contains("--severity medium,low") && m.contains("--fail-on high")),
        );
        assert!(lows_only.check_against(SeverityThreshold::Medium).is_ok());
        assert!(
            GateFilter::default()
                .check_against(SeverityThreshold::Critical)
                .is_ok()
        );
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

    #[test]
    fn readonly_sqlite_schema_inspector_reads_live_wal_and_penta_tables()
    -> Result<(), Box<dyn std::error::Error>> {
        let ws = temp_dir("wal-schema");
        let layout = init_workspace(&ws, "wal-ws", &["127.0.0.1".to_string()])?;
        // Keep store open so WAL sidecar stays live while doctor inspects read-only!
        let store = WorkspaceStore::open(&layout.db_file)?;
        store.upsert_finding(&make_finding("F-WAL", "high", "verified"))?;

        let tables = read_sqlite_schema_tables_readonly(&layout.db_file)?;
        for required in REQUIRED_PENTA_TABLES {
            assert!(
                tables.contains(*required),
                "expected table '{required}' in sqlite_schema, got: {tables:?}"
            );
        }

        let loaded = load_findings_for_gate(&ws)?;
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].record.id, "F-WAL");
        assert_eq!(loaded[0].lane, FindingLane::Candidate);

        drop(store);
        let _ = fs::remove_dir_all(&ws);
        Ok(())
    }
}

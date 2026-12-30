//! Code review engine: findings with a position, an optional source-to-sink trace and a stable
//! fingerprint; the built-in rules ([`rules`] patterns and [`taint`] syntax-tree flow); SARIF 2.1.0
//! import and export ([`sarif`]); the git range helpers.
//!
//! The model is SARIF-shaped so nothing an imported report says is dropped: columns, the first
//! code flow, partial fingerprints, suppressions. Every analysis here is bounded in file size,
//! file count, result count and trace length, and never runs anything from the folder.

mod rules;
mod sarif;
mod taint;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::code_review::{CodeReviewDiff, ConfinedRepo, DiffLineKind, FileChangeKind};

pub use rules::RULES;
pub use sarif::{SarifImport, export_sarif, parse_sarif};

/// Largest file the built-in analysis reads; a larger one is skipped and listed.
pub const MAX_SCAN_FILE_BYTES: u64 = 1024 * 1024;
/// Most findings one scan or one imported report keeps (GitHub code scanning's per-run limit).
pub const MAX_REVIEW_FINDINGS: usize = 25_000;
/// Most steps of a trace kept per finding.
pub const MAX_TRACE_STEPS: usize = 200;
/// Largest SARIF report read, in bytes.
pub const MAX_SARIF_BYTES: usize = 10 * 1024 * 1024;
/// Most skipped files a scan lists by name; the rest are only counted.
pub const MAX_SKIPPED_LISTED: usize = 200;

#[derive(Debug, Error)]
pub enum ReviewError {
    #[error("not a usable SARIF report: {0}")]
    Sarif(String),
    #[error("SARIF report larger than {limit} bytes")]
    SarifTooLarge { limit: usize },
    #[error("SARIF report holds {found} results; at most {limit} are read")]
    TooManyResults { found: usize, limit: usize },
    #[error("SARIF report names a path outside the folder: '{0}'")]
    PathOutside(String),
}

/// SARIF `level`, most serious first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Error,
    Warning,
    Note,
}

impl Level {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Note => "note",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "error" => Some(Self::Error),
            "warning" => Some(Self::Warning),
            "note" | "none" => Some(Self::Note),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepRole {
    Source,
    Step,
    Sink,
}

/// One place on the path of tainted data. Lines and columns count from 1; a column counts
/// characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub message: String,
    pub role: StepRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Builtin,
    Opengrep,
    Sarif,
    Agent,
}

impl Engine {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Builtin => "Built-in",
            Self::Opengrep => "Opengrep",
            Self::Sarif => "SARIF import",
            Self::Agent => "Agent",
        }
    }
}

/// A SARIF suppression kept as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    /// `inSource` or `external`.
    pub kind: String,
    /// `accepted`, `underReview` or `rejected`; empty when the report names none.
    pub status: String,
    pub justification: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFinding {
    /// Identity across scans: see [`fingerprint_for`]. Triage is keyed by it.
    pub fingerprint: String,
    pub rule_id: String,
    pub level: Level,
    /// `CWE-89`, when the rule or the report names one.
    pub cwe: Option<String>,
    pub message: String,
    /// Relative to the reviewed folder, `/` separated.
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub end_line: u32,
    pub end_col: u32,
    pub trace: Vec<TraceStep>,
    pub engine: Engine,
    /// The tool that wrote an imported report (`driver.name`); empty for the built-in engine.
    pub tool: String,
    /// The finding sits on a line a reviewed git range added or changed.
    pub in_diff: bool,
    /// SARIF `partialFingerprints` as read.
    pub partial_fingerprints: BTreeMap<String, String>,
    pub suppression: Option<Suppression>,
    /// Set by the built-in rules.
    #[serde(default)]
    pub group: Option<LineGroup>,
}

/// The lines of one file that one rule flags and that read the same. Nothing but their order
/// tells them apart, so a decision on one is asked again when their number changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineGroup {
    pub key: String,
    pub size: usize,
    /// The fingerprint one more of these lines would have: it finds what an older workspace,
    /// which did not keep `size`, had of them.
    #[serde(skip)]
    pub next: String,
}

/// Why a finding was dismissed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DismissReason {
    FalsePositive,
    UsedInTests,
    WontFix,
    AcceptedRisk,
}

impl DismissReason {
    pub const ALL: [Self; 4] = [
        Self::FalsePositive,
        Self::UsedInTests,
        Self::WontFix,
        Self::AcceptedRisk,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FalsePositive => "false_positive",
            Self::UsedInTests => "used_in_tests",
            Self::WontFix => "wont_fix",
            Self::AcceptedRisk => "accepted_risk",
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::FalsePositive => "False positive",
            Self::UsedInTests => "Used in tests",
            Self::WontFix => "Won't fix",
            Self::AcceptedRisk => "Accepted risk",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == raw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageState {
    Open,
    Confirmed,
    Dismissed,
}

impl TriageState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Confirmed => "confirmed",
            Self::Dismissed => "dismissed",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        [Self::Open, Self::Confirmed, Self::Dismissed]
            .into_iter()
            .find(|s| s.as_str() == raw)
    }
}

/// The reviewer's decision on one finding, kept per fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Triage {
    pub state: TriageState,
    /// Set while the state is `Dismissed`.
    pub reason: Option<DismissReason>,
    pub note: String,
    /// The Penta finding this one is linked to.
    pub linked_finding_id: Option<String>,
    pub updated_at_ms: i64,
}

impl Triage {
    #[must_use]
    pub fn open(at_ms: i64) -> Self {
        Self {
            state: TriageState::Open,
            reason: None,
            note: String::new(),
            linked_finding_id: None,
            updated_at_ms: at_ms,
        }
    }
}

/// The identity of a finding across scans: BLAKE3 of the rule, the file, the line's text with
/// its white space collapsed and how many earlier findings of the rule share that text in that
/// file. A moved line keeps it; an edited one gets a new one.
/// Makes `f`'s fingerprint belong to `source` (an import's path, a tool): the same result
/// from two sources is two findings, and no source can name a fingerprint of another's.
pub fn qualify_fingerprint(source: &str, f: &mut ReviewFinding) {
    let mut h = blake3::Hasher::new();
    h.update(b"source\0");
    h.update(source.as_bytes());
    h.update(&[0]);
    h.update(f.fingerprint.as_bytes());
    f.fingerprint = h.finalize().to_hex()[..32].to_string();
}

#[must_use]
pub fn fingerprint_for(rule_id: &str, file: &str, line_text: &str, occurrence: usize) -> String {
    let mut hasher = blake3::Hasher::new();
    for part in [rule_id, file] {
        hasher.update(part.as_bytes());
        hasher.update(&[0]);
    }
    let mut first = true;
    for word in line_text.split_whitespace() {
        if !first {
            hasher.update(b" ");
        }
        first = false;
        hasher.update(word.as_bytes());
    }
    hasher.update(&[0]);
    hasher.update(&(occurrence as u64).to_le_bytes());
    hasher.finalize().to_hex()[..32].to_string()
}

/// Gives each finding of one file its fingerprint, from that file's text.
pub(crate) fn assign_fingerprints(findings: &mut [ReviewFinding], text: &str) {
    let lines: Vec<&str> = text.lines().collect();
    let line_of = |f: &ReviewFinding| {
        lines
            .get((f.line as usize).saturating_sub(1))
            .copied()
            .unwrap_or("")
    };
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut keys = Vec::with_capacity(findings.len());
    for f in findings.iter_mut() {
        let line = line_of(f);
        let normal = line.split_whitespace().collect::<Vec<_>>().join(" ");
        let key = (f.rule_id.clone(), normal);
        let n = seen.entry(key.clone()).or_insert(0);
        f.fingerprint = fingerprint_for(&f.rule_id, &f.file, line, *n);
        *n += 1;
        keys.push(key);
    }
    for (f, key) in findings.iter_mut().zip(keys) {
        let size = seen.get(&key).copied().unwrap_or(1);
        let line = line_of(f);
        f.group = Some(LineGroup {
            key: fingerprint_for(&f.rule_id, &f.file, line, usize::MAX),
            size,
            next: fingerprint_for(&f.rule_id, &f.file, line, size),
        });
    }
}

/// How a built-in rule finds its flaw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    /// Data from a request, a command line or the page address reaches a dangerous call in
    /// one function.
    Taint,
    /// A pattern on the text with comments blanked.
    Pattern,
    /// A line a reviewed range removed.
    Diff,
}

/// A built-in rule as the Rules list shows it.
#[derive(Debug, Clone, Copy)]
pub struct RuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub cwe: &'static str,
    pub level: Level,
    pub kind: RuleKind,
    pub languages: &'static str,
    pub what: &'static str,
    pub limits: &'static str,
}

#[must_use]
pub fn rule_info(id: &str) -> Option<&'static RuleInfo> {
    RULES.iter().find(|r| r.id == id)
}

/// A file the scan did not read, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedFile {
    pub file: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub findings: Vec<ReviewFinding>,
    pub scanned: usize,
    pub skipped: Vec<SkippedFile>,
    pub skipped_total: usize,
    /// More findings than [`MAX_REVIEW_FINDINGS`]; the first are kept.
    pub truncated: bool,
    pub cancelled: bool,
    /// The files whose findings are all here.
    pub read: HashSet<String>,
}

/// Folders never scanned: what a build or a package manager leaves.
#[must_use]
pub fn is_vendored(path: &str) -> bool {
    path.split('/').any(|part| {
        matches!(
            part,
            "node_modules"
                | "target"
                | ".git"
                | "__pycache__"
                | ".venv"
                | "venv"
                | "site-packages"
                | "dist"
                | "build"
                | ".next"
        )
    })
}

/// A file that probably holds secrets or private keys: never sent to a model.
#[must_use]
pub fn is_sensitive_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    const NAMES: [&str; 14] = [
        "credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".htpasswd",
        ".git-credentials",
        ".dockercfg",
        "kubeconfig",
        "terraform.tfstate",
        "terraform.tfstate.backup",
        "secrets.yml",
        "secrets.yaml",
        "secrets.json",
        "service-account.json",
    ];
    const SUFFIXES: [&str; 14] = [
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".kdbx",
        ".jks",
        ".keystore",
        ".p8",
        ".ovpn",
        ".tfvars",
        ".tfstate",
        ".gpg",
        ".asc",
        ".ppk",
    ];
    const PREFIXES: [&str; 5] = [".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];
    const FOLDERS: [&str; 5] = [".aws", ".ssh", ".kube", ".gnupg", ".docker"];
    NAMES.contains(&name)
        || SUFFIXES.iter().any(|s| name.ends_with(s))
        || PREFIXES.iter().any(|p| name.starts_with(p))
        || lower.split('/').any(|c| FOLDERS.contains(&c))
}

/// The extensions of the files the agent may be sent lines of: source and its plain config.
const AGENT_EXTENSIONS: [&str; 34] = [
    "js", "jsx", "mjs", "cjs", "ts", "tsx", "py", "rs", "go", "java", "kt", "rb", "php", "c", "h",
    "cc", "cpp", "hpp", "cs", "swift", "scala", "sh", "bash", "sql", "html", "css", "vue",
    "svelte", "lua", "pl", "r", "dart", "ex", "exs",
];

/// Whether the agent may be sent lines of `path`: a name with a control character, a file that
/// may hold secrets, or one that is not source code is refused, whatever the reviewer chose.
///
/// # Errors
/// The reason, in words for the pane.
pub fn agent_may_read(path: &str) -> Result<(), String> {
    if path.chars().any(char::is_control) {
        return Err("The file name has control characters, so nothing of it is sent.".to_string());
    }
    if is_sensitive_path(path) {
        return Err(format!(
            "{path} may hold secrets, so nothing of it is sent."
        ));
    }
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if AGENT_EXTENSIONS.contains(&ext.as_str()) {
        Ok(())
    } else {
        Err(format!(
            "{path} is not a source file the agent reads; nothing of it is sent."
        ))
    }
}

/// The findings the built-in rules have on one file's text. Pure: nothing is read or run.
#[must_use]
pub fn analyze_text(file: &str, text: &str) -> Vec<ReviewFinding> {
    analyze_text_until(file, text, &AtomicBool::new(false))
}

/// Whether `file` is there and a scan cannot take it in: its findings are then neither found
/// again nor gone.
#[must_use]
pub fn unreadable(repo: &ConfinedRepo, file: &str) -> bool {
    repo.holds(file)
        && !repo
            .read_file_to_string_with_limit(file, MAX_SCAN_FILE_BYTES)
            .is_ok_and(|text| !text.contains('\0'))
}

/// [`analyze_text`], stopped early (with what it has found so far) when `cancel` is set.
#[must_use]
pub fn analyze_text_until(file: &str, text: &str, cancel: &AtomicBool) -> Vec<ReviewFinding> {
    let mut out = rules::scan_patterns(file, text);
    out.extend(taint::analyze(file, text, cancel));
    out.sort_by(|a, b| {
        (a.line, a.col, a.rule_id.as_str()).cmp(&(b.line, b.col, b.rule_id.as_str()))
    });
    out.dedup_by(|a, b| a.rule_id == b.rule_id && a.line == b.line && a.col == b.col);
    assign_fingerprints(&mut out, text);
    out
}

/// Reads and analyses `files` (relative paths) under `repo`. Files over
/// [`MAX_SCAN_FILE_BYTES`], not UTF-8 text, or in a vendored folder are skipped and listed.
/// `cancel` is read between files; the findings so far are kept.
#[must_use]
pub fn scan_files(repo: &ConfinedRepo, files: &[String], cancel: &AtomicBool) -> ScanReport {
    let mut report = ScanReport::default();
    for file in files {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        if is_vendored(file) {
            continue;
        }
        match repo.read_file_to_string_with_limit(file, MAX_SCAN_FILE_BYTES) {
            Ok(text) if !text.contains('\0') => {
                report.scanned += 1;
                for f in analyze_text_until(file, &text, cancel) {
                    if report.findings.len() >= MAX_REVIEW_FINDINGS {
                        report.truncated = true;
                        break;
                    }
                    report.findings.push(f);
                }
                if !report.truncated && !cancel.load(Ordering::Relaxed) {
                    report.read.insert(file.clone());
                }
            }
            Ok(_) => report.skip(file, "binary file"),
            Err(crate::code_review::CodeReviewError::FileTooLarge { limit, .. }) => {
                report.skip(file, format!("larger than {} KiB", limit / 1024));
            }
            Err(crate::code_review::CodeReviewError::Io(e))
                if e.kind() == std::io::ErrorKind::InvalidData =>
            {
                report.skip(file, "not UTF-8 text");
            }
            Err(e) => report.skip(file, e.to_string()),
        }
        if report.truncated {
            break;
        }
    }
    report
}

impl ScanReport {
    fn skip(&mut self, file: &str, reason: impl Into<String>) {
        self.skipped_total += 1;
        if self.skipped.len() < MAX_SKIPPED_LISTED {
            self.skipped.push(SkippedFile {
                file: file.to_string(),
                reason: reason.into(),
            });
        }
    }
}

/// The lines a diff added, per new file path, as `(first, last)` ranges.
#[must_use]
pub fn changed_lines(diff: &CodeReviewDiff) -> HashMap<String, Vec<(u32, u32)>> {
    let mut map: HashMap<String, Vec<(u32, u32)>> = HashMap::new();
    for file in &diff.files {
        if file.change_kind == FileChangeKind::Deleted {
            continue;
        }
        let ranges = map.entry(file.path.clone()).or_default();
        for hunk in &file.hunks {
            let mut open: Option<(u32, u32)> = None;
            for line in &hunk.lines {
                match (line.kind, line.new_line) {
                    (DiffLineKind::Added, Some(n)) => {
                        open = Some(match open {
                            Some((a, b)) if n == b + 1 => (a, n),
                            Some(done) => {
                                ranges.push(done);
                                (n, n)
                            }
                            None => (n, n),
                        });
                    }
                    _ => {
                        if let Some(done) = open.take() {
                            ranges.push(done);
                        }
                    }
                }
            }
            if let Some(done) = open {
                ranges.push(done);
            }
        }
    }
    map
}

/// Marks the findings that sit on a changed line; returns how many do.
pub fn mark_in_diff(
    findings: &mut [ReviewFinding],
    changed: &HashMap<String, Vec<(u32, u32)>>,
) -> usize {
    let mut n = 0;
    for f in findings {
        f.in_diff = changed
            .get(&f.file)
            .is_some_and(|r| r.iter().any(|&(a, b)| f.line >= a && f.line <= b));
        n += usize::from(f.in_diff);
    }
    n
}

const GUARD_WORDS: [&str; 12] = [
    "isauthenticated",
    "requireauth",
    "login_required",
    "checkpermission",
    "has_permission",
    "authorize",
    "verifytoken",
    "verify_token",
    "ensureloggedin",
    "is_admin",
    "isadmin",
    "csrf",
];

/// A finding for each place a diff removed a line that checked who the caller is, unless
/// the same word stays on a line the diff added to that file. Sits at the first line after
/// the removal in the new file.
#[must_use]
pub fn removed_guard_findings(diff: &CodeReviewDiff) -> Vec<ReviewFinding> {
    let mut out = Vec::new();
    for file in &diff.files {
        if file.is_binary || file.change_kind == FileChangeKind::Deleted {
            continue;
        }
        let added: HashSet<&str> = file
            .hunks
            .iter()
            .flat_map(|h| &h.lines)
            .filter(|l| l.kind == DiffLineKind::Added)
            .flat_map(|l| {
                GUARD_WORDS
                    .iter()
                    .filter(|w| l.content.to_ascii_lowercase().contains(**w))
            })
            .copied()
            .collect();
        for hunk in &file.hunks {
            let mut next_new = hunk.new_start.max(1);
            for line in &hunk.lines {
                match line.kind {
                    DiffLineKind::Removed => {
                        let lower = line.content.to_ascii_lowercase();
                        let Some(word) = GUARD_WORDS
                            .iter()
                            .find(|w| lower.contains(**w) && !added.contains(**w))
                        else {
                            continue;
                        };
                        let shown: String = line.content.trim().chars().take(120).collect();
                        let mut f = ReviewFinding {
                            fingerprint: String::new(),
                            rule_id: "penta.diff.removed-guard".to_string(),
                            level: Level::Warning,
                            cwe: Some("CWE-862".to_string()),
                            message: format!(
                                "This change removed a check on who the caller is (`{word}`): {shown}"
                            ),
                            file: file.path.clone(),
                            line: next_new,
                            col: 1,
                            end_line: next_new,
                            end_col: 1,
                            trace: Vec::new(),
                            engine: Engine::Builtin,
                            tool: String::new(),
                            in_diff: true,
                            partial_fingerprints: BTreeMap::new(),
                            suppression: None,
                            group: None,
                        };
                        f.fingerprint =
                            fingerprint_for(&f.rule_id, &f.file, &line.content, out.len());
                        out.push(f);
                    }
                    DiffLineKind::Added | DiffLineKind::Context => next_new += 1,
                }
            }
        }
    }
    out
}

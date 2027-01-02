//! Code review engine: findings with a position, an optional source-to-sink trace and a stable
//! fingerprint; the built-in rules ([`rules`] patterns, [`taint`] syntax-tree flow, CI
//! [`workflows`] and [`agent_config`] files); SARIF 2.1.0 import and export ([`sarif`]); the git
//! range helpers.
//!
//! The model is SARIF-shaped so nothing an imported report says is dropped: columns, the first
//! code flow, partial fingerprints, suppressions. Every analysis here is bounded in file size,
//! file count, result count and trace length, and never runs anything from the folder.

mod agent_config;
mod guard;
mod rules;
mod sarif;
mod taint;
mod workflows;
mod yaml;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::code_review::{
    CodeReviewDiff, CodeReviewError, ConfinedRepo, DiffLineKind, FileChangeKind, FileDiff,
    MAX_DIFF_LINES_PER_HUNK, MAX_REPO_LIST_FILES,
};

pub use crate::git_marks::place_in_repository;
pub use agent_config::Screen;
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
/// Why what a build or a package manager leaves is not read.
const VENDORED: &str = "in a folder of built or installed code";
/// Most files a range looks through for new ones and for links, by name only.
const MAX_RANGE_LIST_FILES: usize = 200_000;
/// Why a folder of settings that is a link is not read.
const LINKED_FOLDER: &str = "a folder behind a link";
/// Why the files of a submodule are not read.
const SUBMODULE: &str = "a submodule, which is another repository";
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
    /// A setting in a file that CI, an agent or an editor acts on.
    Config,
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
    /// It may hold something the rules look for.
    pub missed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub findings: Vec<ReviewFinding>,
    pub scanned: usize,
    pub skipped: Vec<SkippedFile>,
    pub skipped_total: usize,
    /// Something that may hold a finding was not looked at, or there are more findings than
    /// [`MAX_REVIEW_FINDINGS`]: no finding is then no proof that there is none.
    pub incomplete: bool,
    /// There are more files than one review lists, so some were not looked at and have no name
    /// here.
    pub cut: bool,
    pub cancelled: bool,
    /// The files whose findings are all here.
    pub read: HashSet<String>,
}

/// Folders never scanned: what a build or a package manager leaves.
#[must_use]
pub fn is_vendored(path: &str) -> bool {
    // What runs in CI is kept there, in folders of any name.
    !path.starts_with(".github/")
        && path.split('/').any(|part| {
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

/// The findings the built-in rules have on one file's text. Pure: nothing is read or run, and
/// instructions for an agent are not screened.
#[must_use]
pub fn analyze_text(file: &str, text: &str) -> Vec<ReviewFinding> {
    analyze_text_until(file, text, &|_| Vec::new(), &AtomicBool::new(false))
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
pub fn analyze_text_until(
    file: &str,
    text: &str,
    screen: Screen<'_>,
    cancel: &AtomicBool,
) -> Vec<ReviewFinding> {
    analyze(file, text, screen, cancel).0
}

/// The findings on a text, and why some of it was not understood.
type Analysis = (Vec<ReviewFinding>, Option<&'static str>);

fn analyze(file: &str, text: &str, screen: Screen<'_>, cancel: &AtomicBool) -> Analysis {
    let mut out = rules::scan_patterns(file, text);
    out.extend(taint::analyze(file, text, cancel));
    let (found, unread) = if workflows::reads(file) {
        workflows::analyze(file, text)
    } else {
        agent_config::analyze(file, text, screen)
    };
    out.extend(found);
    let of = |f: &ReviewFinding| (f.line, f.col);
    out.sort_by(|a, b| (of(a), &a.rule_id, a.level).cmp(&(of(b), &b.rule_id, b.level)));
    // One line of a settings file can hold several commands.
    let several = is_config(file);
    out.dedup_by(|a, b| {
        a.rule_id == b.rule_id && of(a) == of(b) && (!several || a.message == b.message)
    });
    assign_fingerprints(&mut out, text);
    (out, unread)
}

/// A workflow, or the settings or instructions of an agent or editor. What a line of it does
/// depends on the others, so a change anywhere in it is a change to all of it.
fn is_config(file: &str) -> bool {
    workflows::reads(file) || agent_config::reads(file)
}

fn has_extension(file: &str, of: &[&str]) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file);
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| of.contains(&ext.to_ascii_lowercase().as_str()))
}

fn holds_code(file: &str) -> bool {
    is_config(file)
        || has_extension(file, &AGENT_EXTENSIONS)
        || has_extension(file, &["mts", "cts"])
}

/// Whether a file of this name is text, also when a byte in it says otherwise.
fn holds_text(file: &str) -> bool {
    const TEXT: [&str; 12] = [
        "yml",
        "yaml",
        "json",
        "toml",
        "ini",
        "cfg",
        "conf",
        "env",
        "properties",
        "xml",
        "md",
        "txt",
    ];
    let name = file.rsplit('/').next().unwrap_or(file);
    holds_code(file) || has_extension(file, &TEXT) || name.starts_with(".env")
}

/// Whether a file of this name is never text, or is a list of packages that a tool wrote, so that
/// not reading it misses nothing.
fn holds_nothing(file: &str) -> bool {
    const BINARY: [&str; 46] = [
        "png", "jpg", "jpeg", "gif", "webp", "avif", "ico", "icns", "bmp", "tiff", "psd", "pdf",
        "zip", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "tar", "jar", "war", "class", "so",
        "dylib", "dll", "exe", "a", "o", "lib", "wasm", "woff", "woff2", "ttf", "otf", "eot",
        "mp3", "mp4", "mov", "wav", "webm", "sqlite", "db", "bin", "onnx",
    ];
    const PACKAGES: [&str; 3] = ["package-lock.json", "pnpm-lock.yaml", "go.sum"];
    let name = file.rsplit('/').next().unwrap_or(file);
    has_extension(file, &BINARY) || name.ends_with(".lock") || PACKAGES.contains(&name)
}

/// Whether `file` is `place`, or is in the folder `place`.
fn is_in(file: &str, place: &str) -> bool {
    file.strip_prefix(place.trim_end_matches('/'))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn is_left_out(file: &str, exclude: &[String]) -> bool {
    exclude
        .iter()
        .any(|out| is_in(file, out.trim_start_matches("./")))
}

/// Reads and analyses `files` (relative paths) under `repo`. Files over
/// [`MAX_SCAN_FILE_BYTES`], not UTF-8 text, or in a vendored folder are skipped and listed.
/// `screen` reads the files an agent takes orders from. `cancel` is read between files; the
/// findings so far are kept.
#[must_use]
pub fn scan_files(
    repo: &ConfinedRepo,
    files: &[String],
    screen: Screen<'_>,
    cancel: &AtomicBool,
) -> ScanReport {
    let mut report = ScanReport::default();
    for file in files {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        if is_vendored(file) {
            report.skip(file, VENDORED, false);
            continue;
        }
        match repo.read_file_to_string_with_limit(file, MAX_SCAN_FILE_BYTES) {
            Ok(text) if !text.contains('\0') => {
                let (found, unread) = analyze(file, &text, screen, cancel);
                let room = MAX_REVIEW_FINDINGS - report.findings.len();
                let full = found.len() > room;
                report.findings.extend(found.into_iter().take(room));
                if full {
                    report.incomplete = true;
                    break;
                }
                if let Some(why) = unread {
                    report.skip(file, why, true);
                    continue;
                }
                report.scanned += 1;
                if !cancel.load(Ordering::Relaxed) {
                    report.read.insert(file.clone());
                }
            }
            Ok(_) => report.skip(file, "binary file", holds_text(file)),
            Err(e) => {
                // A folder of the repository is read under its own name.
                let missed = !holds_nothing(file)
                    && !repo.links_to_folder(file)
                    && (holds_text(file) || !repo.starts_binary(file));
                let why = match e {
                    CodeReviewError::FileTooLarge { limit, .. } => {
                        format!("larger than {} KiB", limit / 1024)
                    }
                    CodeReviewError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                        "not UTF-8 text".to_string()
                    }
                    e => e.to_string(),
                };
                report.skip(file, why, missed);
            }
        }
    }
    report
}

/// [`scan_files`] on a whole folder. Settings and instructions are also read through a link,
/// as an agent reads them. What is in `exclude`, files or folders, is left out.
///
/// # Errors
/// The folder cannot be listed.
pub fn scan_folder(
    repo: &ConfinedRepo,
    exclude: &[String],
    screen: Screen<'_>,
    cancel: &AtomicBool,
) -> Result<ScanReport, CodeReviewError> {
    let skip = |folder: &str| is_vendored(folder) || is_left_out(folder, exclude);
    let listed = repo.walk(MAX_REPO_LIST_FILES, &skip)?;
    let (links, hidden) = code_links(repo, &listed.links, &skip);
    let mut files = listed.files;
    files.extend(links.into_iter().map(|(link, _)| link));
    files.retain(|file| !is_left_out(file, exclude));
    let mut report = scan_files(repo, &files, screen, cancel);
    report.cut = listed.cut;
    report.incomplete |= listed.cut;
    for (link, _) in hidden.iter().filter(|(l, _)| !is_left_out(l, exclude)) {
        report.skip(link, LINKED_FOLDER, true);
    }
    Ok(report)
}

/// A link, and what in the repository it leads to.
type Link = (String, Option<String>);

/// The links an agent or a program reads as settings or code although what they lead to is not
/// read as that, or is skipped; and the folders of settings that are links themselves, and so not read.
fn code_links(
    repo: &ConfinedRepo,
    links: &[String],
    skip: &dyn Fn(&str) -> bool,
) -> (Vec<Link>, Vec<Link>) {
    let name = |file: &str| file.rsplit('/').next().unwrap_or(file).to_ascii_lowercase();
    let kind = |file: &str| {
        let name = name(file);
        name.rsplit_once('.').map(|(_, ext)| ext.to_string())
    };
    let with_target = |link: &String| (link.clone(), repo.link_target(link));
    let hidden = links.iter().filter(|link| agent_config::is_folder(link));
    let hidden = hidden.map(with_target).collect();
    let links = links
        .iter()
        .filter(|link| holds_code(link))
        .map(with_target);
    let links = links.filter(|(link, target)| {
        !target.as_deref().is_some_and(|t| {
            let same = if is_config(link) {
                is_config(t) && (name(t) == name(link) || name(t).ends_with(".md"))
            } else {
                !is_config(t)
            };
            same && !skip(t) && kind(t) == kind(link)
        })
    });
    (links.collect(), hidden)
}

impl ScanReport {
    /// `missed` when the file may hold something the rules look for.
    fn skip(&mut self, file: &str, reason: impl Into<String>, missed: bool) {
        self.incomplete |= missed;
        self.skipped_total += 1;
        if missed && self.skipped.len() >= MAX_SKIPPED_LISTED {
            // The names that matter are not pushed out by those that do not.
            if let Some(at) = self.skipped.iter().rposition(|s| !s.missed) {
                self.skipped.remove(at);
            }
        }
        if self.skipped.len() < MAX_SKIPPED_LISTED {
            self.skipped.push(SkippedFile {
                file: file.to_string(),
                reason: reason.into(),
                missed,
            });
        }
    }
}

/// What a range changed, and where.
#[derive(Debug)]
pub struct Changes {
    pub diff: CodeReviewDiff,
    /// The changed files that are there, in name order.
    pub files: Vec<String>,
    lines: HashMap<String, Vec<(u32, u32)>>,
    /// Folders of settings that are links, and so not read.
    hidden: Vec<String>,
    /// New files and folders of built or installed code, which are not read.
    vendored: Vec<String>,
    /// Submodules that are new or at another commit.
    submodules: Vec<String>,
    /// Git names more than was taken in.
    cut: bool,
}

impl Changes {
    /// What `head` changed since it left `base`, or, without a head, what the folder holds now
    /// that `base` did not: also files git does not track yet. What is in `exclude`, files or
    /// folders, is left out.
    ///
    /// # Errors
    /// Git cannot be run on this repository, or the range is not in it.
    pub fn read(
        repo: &ConfinedRepo,
        base: &str,
        head: Option<&str>,
        exclude: &[String],
    ) -> Result<Self, CodeReviewError> {
        let mut diff = repo.git_diff(base, head)?;
        // Also what is left out, as a link that is not may lead to it.
        let touched: Vec<String> = changed_lines(&diff).into_keys().collect();
        diff.files.retain(|f| !is_left_out(&f.path, exclude));
        let mut lines = changed_lines(&diff);
        let mut cut = diff.truncated;
        let there = diff
            .files
            .iter()
            .filter(|f| f.change_kind != FileChangeKind::Deleted);
        let (submodules, files): (Vec<_>, Vec<_>) = there.partition(|f| f.is_submodule);
        let paths = |of: Vec<&FileDiff>| of.iter().map(|f| f.path.clone()).collect::<Vec<_>>();
        let (submodules, mut files) = (paths(submodules), paths(files));
        let (mut hidden, mut vendored) = (Vec::new(), Vec::<String>::new());
        if head.is_none() {
            let status = repo.git_status()?;
            cut |= status.truncated;
            let new: Vec<String> = status
                .changed
                .into_iter()
                .filter_map(|(path, mark)| (mark == '?').then_some(path))
                .collect();
            let skip = |folder: &str| is_vendored(folder) || is_left_out(folder, exclude);
            let listed = repo.walk(MAX_RANGE_LIST_FILES, &skip)?;
            cut |= listed.cut;
            vendored = new.iter().filter(|n| is_vendored(n)).cloned().collect();
            let found = listed
                .files
                .into_iter()
                .filter(|file| !is_left_out(file, exclude) && new.iter().any(|n| is_in(file, n)));
            for file in found {
                if lines.insert(file.clone(), vec![(1, u32::MAX)]).is_none() {
                    files.push(file);
                }
            }
            // A link says what its target says, so it changes with it, and all of it.
            let changed = |(link, target): &Link| {
                let holds = |to: &String| {
                    touched.iter().any(|file| is_in(file, to))
                        || new.iter().any(|n| is_in(to, n) || is_in(n, to))
                };
                !is_left_out(link, exclude) && (holds(link) || target.as_ref().is_some_and(holds))
            };
            let (mut links, mut folders) = code_links(repo, &listed.links, &skip);
            links.retain(changed);
            folders.retain(changed);
            for (link, _) in links {
                if lines.insert(link.clone(), vec![(1, u32::MAX)]).is_none() {
                    files.push(link);
                }
            }
            hidden = folders.into_iter().map(|(link, _)| link).collect();
        }
        files.sort();
        Ok(Self {
            diff,
            files,
            lines,
            hidden,
            vendored,
            submodules,
            cut,
        })
    }

    /// Whether `file` was changed and is still there.
    #[must_use]
    pub fn holds(&self, file: &str) -> bool {
        self.lines.contains_key(file)
    }

    /// Scans the changed files as they are in the folder, marks the findings on changed lines
    /// and adds the checks the range removed.
    #[must_use]
    pub fn scan(&self, repo: &ConfinedRepo, screen: Screen<'_>, cancel: &AtomicBool) -> ScanReport {
        let mut report = scan_files(repo, &self.files, screen, cancel);
        report.cut = self.cut;
        report.incomplete |= self.cut;
        for place in &self.submodules {
            report.skip(place, SUBMODULE, !is_vendored(place));
        }
        for place in &self.vendored {
            report.skip(place, VENDORED, false);
        }
        for link in &self.hidden {
            report.skip(link, LINKED_FOLDER, true);
        }
        mark_in_diff(&mut report.findings, &self.lines);
        report.findings.extend(removed_guard_findings(&self.diff));
        report
    }
}

/// The lines a diff added, per new file path, as `(first, last)` ranges. A file git shows no
/// lines of counts whole: the repository itself can have git call any file binary.
#[must_use]
pub fn changed_lines(diff: &CodeReviewDiff) -> HashMap<String, Vec<(u32, u32)>> {
    let mut map: HashMap<String, Vec<(u32, u32)>> = HashMap::new();
    for file in &diff.files {
        if file.change_kind == FileChangeKind::Deleted {
            continue;
        }
        let ranges = map.entry(file.path.clone()).or_default();
        // Under another name other rules read it.
        if file.is_binary || file.change_kind == FileChangeKind::Renamed {
            ranges.push((1, u32::MAX));
        }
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
            // Past the bound the diff keeps no lines: what follows counts as changed.
            if hunk.lines.len() >= MAX_DIFF_LINES_PER_HUNK {
                let from = hunk.lines.iter().rev().find_map(|l| l.new_line);
                let to = hunk.new_start.saturating_add(hunk.new_count);
                ranges.push((from.unwrap_or(hunk.new_start), to));
            }
        }
    }
    map
}

/// Marks the findings that sit on a changed line, or in a changed settings file.
fn mark_in_diff(findings: &mut [ReviewFinding], changed: &HashMap<String, Vec<(u32, u32)>>) {
    for f in findings {
        f.in_diff = changed.get(&f.file).is_some_and(|ranges| {
            is_config(&f.file) || ranges.iter().any(|&(a, b)| f.line >= a && f.line <= b)
        });
    }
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
                        let shown = rules::quoted(&line.content, 120);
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

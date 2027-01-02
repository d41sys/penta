//! Confined repository reader, unified diff parser, and deterministic security hotspot ranker
//! for Track 2 Security Code Review (`W13`).

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use cap_std::ambient_authority;
use cap_std::fs::Dir;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum byte size permitted when reading a single repository file into memory (2 MiB).
pub const MAX_REPO_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum byte size permitted for a unified diff payload (8 MiB).
pub const MAX_DIFF_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of file entries parsed from a single diff.
pub const MAX_DIFF_FILES: usize = 2_000;
/// Maximum number of hunks parsed per file diff.
pub const MAX_DIFF_HUNKS_PER_FILE: usize = 2_000;
/// Maximum number of lines parsed per diff hunk.
pub const MAX_DIFF_LINES_PER_HUNK: usize = 20_000;
/// Maximum byte length allowed for a Git ref expression.
pub const MAX_GIT_REF_LEN: usize = 256;
/// Maximum hotspots emitted per file to keep ranking bounded.
pub const MAX_HOTSPOTS_PER_FILE: usize = 64;
/// Maximum files returned by [`ConfinedRepo::list_files`].
pub const MAX_REPO_LIST_FILES: usize = 10_000;
/// Maximum directory depth traversed by [`ConfinedRepo::list_files`].
pub const MAX_REPO_WALK_DEPTH: usize = 32;
/// Maximum byte length inspected per source/diff line by the hotspot ranker.
const MAX_INSPECTED_LINE_BYTES: usize = 4_096;
/// Maximum byte length stored for a hotspot evidence snippet.
const MAX_SNIPPET_BYTES: usize = 200;

/// What git says about a folder's files ([`ConfinedRepo::git_status`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitMarks {
    /// Changed or untracked paths with their mark: `M` modified, `A` added, `D` deleted,
    /// `R` renamed, `U` conflicted, `?` untracked. A path ending in `/` is a whole folder.
    pub changed: Vec<(String, char)>,
    /// Ignored paths; one ending in `/` is a whole ignored folder.
    pub ignored: Vec<String>,
    /// The status was longer than what is read, so the marks stop at a whole entry.
    pub truncated: bool,
}

/// Errors produced by confined repository I/O, Git ref validation, and diff parsing.
#[derive(Debug, Error)]
pub enum CodeReviewError {
    #[error("path escapes repository root or is invalid: '{path}'")]
    PathEscapeBlocked { path: String },
    #[error("'{path}' holds secrets that Penta keeps and is not read")]
    HoldsSecrets { path: String },
    #[error("file '{path}' exceeds maximum read limit of {limit} bytes")]
    FileTooLarge { path: String, limit: u64 },
    #[error("diff exceeds maximum size limit of {limit} bytes")]
    DiffTooLarge { limit: usize },
    #[error("invalid git ref '{reference}': {reason}")]
    InvalidGitRef { reference: String, reason: String },
    #[error("git diff failed (status {status:?}): {stderr}")]
    GitCommandFailed { status: Option<i32>, stderr: String },
    #[error("malformed unified diff at line {line}: {detail}")]
    MalformedDiff { line: usize, detail: String },
    #[error("invalid code review status '{0}': expected unreviewed, in_review, clean, or flagged")]
    InvalidReviewStatus(String),
    /// Git marks are not computed: the repository's own configuration names programs git
    /// would run, or is not understood.
    #[error("git marks are off: {reason}")]
    GitMarksOff { reason: String },
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// Review coverage state for a repository file in the code review ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeReviewStatus {
    Unreviewed,
    InReview,
    Clean,
    Flagged,
}

impl CodeReviewStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unreviewed => "unreviewed",
            Self::InReview => "in_review",
            Self::Clean => "clean",
            Self::Flagged => "flagged",
        }
    }

    /// Strictly parse a review status string (`unreviewed`, `in_review`, `clean`, `flagged`).
    pub fn parse(raw: &str) -> Result<Self, CodeReviewError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "unreviewed" => Ok(Self::Unreviewed),
            "in_review" | "in review" | "inreview" => Ok(Self::InReview),
            "clean" => Ok(Self::Clean),
            "flagged" => Ok(Self::Flagged),
            _ => Err(CodeReviewError::InvalidReviewStatus(raw.to_string())),
        }
    }
}

impl FromStr for CodeReviewStatus {
    type Err = CodeReviewError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for CodeReviewStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Security hotspot category assigned deterministically during diff/file triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HotspotCategory {
    AuthRbac,
    RouteHandler,
    Crypto,
    SqlSink,
    ShellSink,
    Deserialization,
    #[serde(rename = "iac")]
    IaC,
    Dependency,
    SecretPattern,
}

impl HotspotCategory {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AuthRbac => "auth_rbac",
            Self::RouteHandler => "route_handler",
            Self::Crypto => "crypto",
            Self::SqlSink => "sql_sink",
            Self::ShellSink => "shell_sink",
            Self::Deserialization => "deserialization",
            Self::IaC => "iac",
            Self::Dependency => "dependency",
            Self::SecretPattern => "secret_pattern",
        }
    }
}

impl fmt::Display for HotspotCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of line inside a unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Added,
    Removed,
}

/// Single line inside a parsed unified diff hunk with old/new 1-based line numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub content: String,
}

/// Single `@@ -a,b +c,d @@` hunk within a [`FileDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub header: String,
    pub old_start: u32,
    pub old_count: u32,
    pub new_start: u32,
    pub new_count: u32,
    pub lines: Vec<DiffLine>,
}

/// Change disposition of a file inside a unified diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
}

/// Parsed diff for a single file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    pub path: String,
    pub old_path: Option<String>,
    pub change_kind: FileChangeKind,
    pub is_binary: bool,
    /// Another repository, of which only the commit is named here.
    #[serde(default)]
    pub is_submodule: bool,
    pub additions: u32,
    pub deletions: u32,
    pub hunks: Vec<DiffHunk>,
}

/// Structured result of parsing a unified diff (from `git diff base..head` or raw text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeReviewDiff {
    pub base_ref: Option<String>,
    pub head_ref: Option<String>,
    pub files: Vec<FileDiff>,
    pub total_additions: u32,
    pub total_deletions: u32,
    /// Files or hunks past a bound were left out.
    #[serde(default)]
    pub truncated: bool,
}

/// Single line-anchored security hotspot discovered by the deterministic ranker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityHotspot {
    pub file_path: String,
    pub line: u32,
    pub category: HotspotCategory,
    pub score: u8,
    pub rationale: String,
    pub snippet: String,
}

/// Aggregated deterministic hotspot score for one repository file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotspotScore {
    pub file_path: String,
    pub score: u8,
    pub categories: Vec<HotspotCategory>,
    pub hotspots: Vec<SecurityHotspot>,
}

/// Persisted file coverage row in `code_review_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeReviewFileRecord {
    pub file_path: String,
    pub status: CodeReviewStatus,
    pub hotspot_score: u8,
    pub hotspot_categories: Vec<HotspotCategory>,
    pub updated_at_ms: i64,
}

/// Input payload for creating or updating a line-anchored code review annotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeReviewAnnotationInput {
    pub id: Option<String>,
    pub file_path: String,
    pub line_start: u32,
    pub line_end: u32,
    pub severity: String,
    pub category: String,
    pub body: String,
    pub linked_finding_id: Option<String>,
}

/// Persisted line-anchored code review annotation row in `code_review_annotations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeReviewAnnotationRecord {
    pub id: String,
    pub file_path: String,
    pub line_start: u32,
    pub line_end: u32,
    pub severity: String,
    pub category: String,
    pub body: String,
    pub linked_finding_id: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Aggregate file coverage and annotation counts across the workspace code review ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeReviewCoverageSummary {
    pub total_files: usize,
    pub unreviewed: usize,
    pub in_review: usize,
    pub clean: usize,
    pub flagged: usize,
    pub total_annotations: usize,
    pub highest_hotspot_score: u8,
}

/// Capability-confined repository reader backed by [`cap_std::fs::Dir`].
///
/// Refuses `..`, `.`, absolute paths, NUL bytes, and symlink escapes outside the repository root.
#[derive(Debug)]
pub struct ConfinedRepo {
    dir: Dir,
    root_path: PathBuf,
}

impl ConfinedRepo {
    /// Open a repository root directory with `cap-std` confinement.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, CodeReviewError> {
        let root_ref = root.as_ref();
        let dir = Dir::open_ambient_dir(root_ref, ambient_authority())?;
        let root_path = normalize_git_cwd_path(
            &root_ref
                .canonicalize()
                .unwrap_or_else(|_| root_ref.to_path_buf()),
        );
        Ok(Self { dir, root_path })
    }

    /// Return the opened repository root path.
    #[must_use]
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Read a repository-relative UTF-8 file with the default [`MAX_REPO_FILE_BYTES`] cap (2 MiB).
    pub fn read_file_to_string(
        &self,
        rel_path: impl AsRef<Path>,
    ) -> Result<String, CodeReviewError> {
        self.read_file_to_string_with_limit(rel_path, MAX_REPO_FILE_BYTES)
    }

    /// Read a repository-relative UTF-8 file enforcing an explicit byte cap.
    pub fn read_file_to_string_with_limit(
        &self,
        rel_path: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<String, CodeReviewError> {
        let bytes = self.read_file_bytes_with_limit(rel_path, max_bytes)?;
        String::from_utf8(bytes)
            .map_err(|e| CodeReviewError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))
    }

    /// Read raw bytes of a repository-relative file enforcing `max_bytes` and `cap-std` confinement.
    pub fn read_file_bytes_with_limit(
        &self,
        rel_path: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Vec<u8>, CodeReviewError> {
        let rel = rel_path.as_ref();
        validate_confined_relative_path(rel)?;
        if holds_penta_secrets(&self.root_path, rel) {
            return Err(CodeReviewError::HoldsSecrets {
                path: rel.display().to_string(),
            });
        }
        let file = self.dir.open(rel).map_err(|e| map_cap_escape(rel, e))?;
        let mut limited = file.take(max_bytes.saturating_add(1));
        let mut bytes = Vec::new();
        let mut chunk = [0_u8; 16 * 1024];
        loop {
            let n = limited.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..n]);
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
                return Err(CodeReviewError::FileTooLarge {
                    path: rel.display().to_string(),
                    limit: max_bytes,
                });
            }
        }
        Ok(bytes)
    }

    /// Whether something is at `rel` under that very name, readable or not: where the disk
    /// ignores letter case, a file renamed only in case is gone from its old name. A path that
    /// leaves the root is nothing.
    #[must_use]
    pub fn holds(&self, rel: &str) -> bool {
        let path = Path::new(rel);
        if validate_confined_relative_path(path).is_err()
            || self.dir.symlink_metadata(path).is_err()
        {
            return false;
        }
        let mut parent = std::path::PathBuf::from(".");
        path.components().all(|part| {
            let std::path::Component::Normal(name) = part else {
                return true;
            };
            // A folder that cannot be listed does not say the file is gone.
            let named = self.dir.read_dir(&parent).map_or(true, |mut entries| {
                entries.any(|entry| entry.is_ok_and(|entry| entry.file_name() == name))
            });
            parent.push(name);
            named
        })
    }

    /// Deterministically list non-symlink regular files inside the repository (excluding `.git`).
    pub fn list_files(&self, max_files: usize) -> Result<Vec<String>, CodeReviewError> {
        let cap = max_files.min(MAX_REPO_LIST_FILES);
        Ok(self.walk(cap, &|_| false)?.files)
    }

    /// [`Self::list_files`], with what it leaves out. Folders that `skip` names are not entered.
    pub(crate) fn walk(
        &self,
        max_files: usize,
        skip: &dyn Fn(&str) -> bool,
    ) -> Result<Listing, CodeReviewError> {
        let mut out = Listing::default();
        walk_confined_dir(&self.dir, "", 0, max_files, skip, &mut out)?;
        out.files.sort();
        Ok(out)
    }

    /// Whether a file starts as no text does, with a NUL byte.
    pub(crate) fn starts_binary(&self, rel: &str) -> bool {
        let mut start = Vec::new();
        self.dir.open(rel).is_ok_and(|file| {
            file.take(8 * 1024).read_to_end(&mut start).is_ok() && start.contains(&0)
        })
    }

    /// Whether `rel` is a link to a folder of this repository.
    pub(crate) fn links_to_folder(&self, rel: &str) -> bool {
        self.link_target(rel)
            .is_some_and(|to| to != rel && self.dir.is_dir(&to))
    }

    /// The file or folder in this repository that `link` leads to.
    pub(crate) fn link_target(&self, link: &str) -> Option<String> {
        let root = std::fs::canonicalize(&self.root_path).ok()?;
        let target = std::fs::canonicalize(root.join(link)).ok()?;
        let inside = target.strip_prefix(&root).ok()?;
        Some(inside.to_str()?.replace(std::path::MAIN_SEPARATOR, "/"))
    }

    /// What changed since `head_ref` left `base_ref`, up to `head_ref` or, without one, to the
    /// files as they are now. Run through the hardened runner of [`crate::git_marks`] (empty
    /// environment, no external diff or text conversion, the repository's configuration checked
    /// first) against this repository, paths relative to its root.
    pub fn git_diff(
        &self,
        base_ref: &str,
        head_ref: Option<&str>,
    ) -> Result<CodeReviewDiff, CodeReviewError> {
        validate_git_ref(base_ref)?;
        if let Some(head_ref) = head_ref {
            validate_git_ref(head_ref)?;
        }
        let run = crate::git_marks::GitRun {
            cap: MAX_DIFF_BYTES,
            timeout: std::time::Duration::from_secs(30),
            ..crate::git_marks::GitRun::default()
        };
        let buf = crate::git_marks::diff(self, base_ref, head_ref, &run)?;
        let raw_diff = String::from_utf8_lossy(&buf);
        parse_unified_diff(&raw_diff, Some(base_ref), head_ref)
    }

    /// What git says about the files under this root: changed and untracked paths with their
    /// mark, and ignored paths. See [`crate::git_marks`] for how it keeps a repository's own
    /// configuration from running anything.
    pub fn git_status(&self) -> Result<GitMarks, CodeReviewError> {
        crate::git_marks::status(self, &crate::git_marks::GitRun::default())
    }
}

/// Whether `rel` under `root`, followed through links, is a file in which Penta keeps secrets
/// (passwords of logins and proxies, client certificates, signing keys, the agent's keys, the
/// proxy's private key), the database of a workspace, which holds the traffic and the tokens in
/// it, or a lock, temporary or backup copy of one. A workspace is often inside the source folder,
/// so whatever reads files for an agent asks this first.
#[must_use]
pub fn holds_penta_secrets(root: &Path, rel: &Path) -> bool {
    names_penta_secrets(rel)
        || std::fs::canonicalize(root.join(rel))
            .is_ok_and(|real| names_penta_secrets(&real) || in_secrets_folder(&real))
}

/// Whether the real path `file` lies in the `secrets/` folder of Penta's own folder, which a
/// source folder may hold.
fn in_secrets_folder(file: &Path) -> bool {
    os::penta_home()
        .and_then(|home| std::fs::canonicalize(home.join("secrets")).ok())
        .is_some_and(|secrets| file.starts_with(secrets))
}

fn names_penta_secrets(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        // A case-insensitive disk opens the file under any spelling of its name.
        let name = name.to_string_lossy().to_ascii_lowercase();
        name.contains(".penta-vault")
            || name.contains("penta-proxy-ca.key")
            || name.contains("workspace.sqlite")
            || name.starts_with("workspace.db")
    })
}

/// Strictly validate a repository-relative file path (shared by [`ConfinedRepo`] and SQLite store).
pub fn validate_confined_relative_path(path: &Path) -> Result<(), CodeReviewError> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty()
        || raw_bytes.contains(&0)
        || raw_bytes.contains(&b'\\')
        || path.is_absolute()
    {
        return Err(CodeReviewError::PathEscapeBlocked {
            path: path.display().to_string(),
        });
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(CodeReviewError::PathEscapeBlocked {
                    path: path.display().to_string(),
                });
            }
        }
    }
    if !has_normal {
        return Err(CodeReviewError::PathEscapeBlocked {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

/// Strictly validate a single Git ref to prevent CLI option injection (`-` prefix) and
/// unexpected rev-parse metacharacters.
pub fn validate_git_ref(reference: &str) -> Result<(), CodeReviewError> {
    if reference.is_empty() {
        return Err(CodeReviewError::InvalidGitRef {
            reference: reference.to_string(),
            reason: "ref must not be empty".to_string(),
        });
    }
    if reference.len() > MAX_GIT_REF_LEN {
        return Err(CodeReviewError::InvalidGitRef {
            reference: reference.to_string(),
            reason: format!("ref exceeds {MAX_GIT_REF_LEN} bytes"),
        });
    }
    if reference.starts_with('-') {
        return Err(CodeReviewError::InvalidGitRef {
            reference: reference.to_string(),
            reason: "ref must not start with '-' (option injection blocked)".to_string(),
        });
    }
    if reference.starts_with('/')
        || reference.ends_with('/')
        || reference.starts_with('.')
        || reference.ends_with('.')
        || reference.ends_with(".lock")
    {
        return Err(CodeReviewError::InvalidGitRef {
            reference: reference.to_string(),
            reason: "ref has invalid leading/trailing slash, dot, or .lock suffix".to_string(),
        });
    }
    if reference.contains("..") || reference.contains("//") || reference.contains("@{") {
        return Err(CodeReviewError::InvalidGitRef {
            reference: reference.to_string(),
            reason: "ref contains forbidden sequence ('..', '//', or '@{')".to_string(),
        });
    }
    for byte in reference.bytes() {
        let allowed = byte.is_ascii_alphanumeric()
            || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'~' | b'^' | b'+');
        if !allowed {
            return Err(CodeReviewError::InvalidGitRef {
                reference: reference.to_string(),
                reason: format!("ref contains disallowed byte 0x{byte:02x}"),
            });
        }
    }
    Ok(())
}

/// Parse unified diff text (`git diff` output or standard `---`/`+++` unified diff) into
/// structured file diffs, hunks, and numbered lines.
pub fn parse_unified_diff(
    raw: &str,
    base_ref: Option<&str>,
    head_ref: Option<&str>,
) -> Result<CodeReviewDiff, CodeReviewError> {
    if raw.len() > MAX_DIFF_BYTES {
        return Err(CodeReviewError::DiffTooLarge {
            limit: MAX_DIFF_BYTES,
        });
    }

    let mut files: Vec<FileDiff> = Vec::new();
    let mut current_file: Option<FileDiff> = None;
    let mut current_hunk: Option<DiffHunk> = None;
    let mut old_cursor: u32 = 0;
    let mut new_cursor: u32 = 0;
    let mut old_remaining: u32 = 0;
    let mut new_remaining: u32 = 0;

    let truncated = Cell::new(false);
    let flush_hunk = |file: &mut Option<FileDiff>, hunk: &mut Option<DiffHunk>| {
        if let (Some(f), Some(h)) = (file.as_mut(), hunk.take()) {
            if f.hunks.len() < MAX_DIFF_HUNKS_PER_FILE {
                f.hunks.push(h);
            } else {
                truncated.set(true);
            }
        }
    };
    let flush_file =
        |files: &mut Vec<FileDiff>, file: &mut Option<FileDiff>, hunk: &mut Option<DiffHunk>| {
            flush_hunk(file, hunk);
            if let Some(f) = file.take() {
                if files.len() < MAX_DIFF_FILES {
                    files.push(f);
                } else {
                    truncated.set(true);
                }
            }
        };

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_file(&mut files, &mut current_file, &mut current_hunk);
            let (old_p, new_p) = parse_git_diff_header_paths(rest);
            let same_path = old_p == new_p;
            current_file = Some(FileDiff {
                path: new_p,
                old_path: if same_path { None } else { Some(old_p) },
                change_kind: FileChangeKind::Modified,
                is_binary: false,
                is_submodule: false,
                additions: 0,
                deletions: 0,
                hunks: Vec::new(),
            });
            continue;
        }

        // Support bare unified diffs that start directly with `--- ` without `diff --git`.
        if line.starts_with("--- ") && current_hunk.is_none() {
            let parsed_old = strip_diff_path_prefix(line.trim_start_matches("--- "));
            if current_file.is_none() {
                current_file = Some(FileDiff {
                    path: parsed_old.clone().unwrap_or_default(),
                    old_path: parsed_old.clone(),
                    change_kind: if parsed_old.is_none() {
                        FileChangeKind::Added
                    } else {
                        FileChangeKind::Modified
                    },
                    is_binary: false,
                    is_submodule: false,
                    additions: 0,
                    deletions: 0,
                    hunks: Vec::new(),
                });
            } else if let Some(file) = current_file.as_mut() {
                if parsed_old.is_none() {
                    file.change_kind = FileChangeKind::Added;
                    file.old_path = None;
                } else if file.old_path.is_none() && parsed_old.as_deref() != Some(&file.path) {
                    file.old_path = parsed_old;
                }
            }
            continue;
        }

        if line.starts_with("+++ ") && current_hunk.is_none() {
            let parsed_new = strip_diff_path_prefix(line.trim_start_matches("+++ "));
            if let Some(file) = current_file.as_mut() {
                match parsed_new {
                    None => {
                        file.change_kind = FileChangeKind::Deleted;
                        if file.path.is_empty()
                            && let Some(old) = file.old_path.clone()
                        {
                            file.path = old;
                        }
                    }
                    Some(new_p) => {
                        if file.old_path.as_deref() == Some(new_p.as_str()) {
                            file.old_path = None;
                        }
                        file.path = new_p;
                    }
                }
            }
            continue;
        }

        if current_hunk.is_none()
            && let Some(file) = current_file.as_mut()
        {
            // `new file mode 160000`, or the end of `index 1234..5678 160000`.
            file.is_submodule |= line.ends_with(" 160000")
                && ["new file mode ", "index "]
                    .iter()
                    .any(|is| line.starts_with(is));
            if line.starts_with("new file mode ") {
                file.change_kind = FileChangeKind::Added;
                file.old_path = None;
                continue;
            }
            if line.starts_with("deleted file mode ") {
                file.change_kind = FileChangeKind::Deleted;
                continue;
            }
            if let Some(from) = line.strip_prefix("rename from ") {
                file.change_kind = FileChangeKind::Renamed;
                file.old_path = Some(unquote_git_path(from));
                continue;
            }
            if let Some(to) = line.strip_prefix("rename to ") {
                file.change_kind = FileChangeKind::Renamed;
                file.path = unquote_git_path(to);
                continue;
            }
            if line.starts_with("Binary files ") || line == "GIT binary patch" {
                file.is_binary = true;
                continue;
            }
        }

        if line.starts_with("@@ ") {
            flush_hunk(&mut current_file, &mut current_hunk);
            let (old_start, old_count, new_start, new_count) = parse_hunk_header(line, line_no)?;
            old_cursor = old_start;
            new_cursor = new_start;
            old_remaining = old_count;
            new_remaining = new_count;
            current_hunk = Some(DiffHunk {
                header: line.to_string(),
                old_start,
                old_count,
                new_start,
                new_count,
                lines: Vec::new(),
            });
            continue;
        }

        if let Some(hunk) = current_hunk.as_mut() {
            if line.starts_with("\\ No newline at end of file") {
                continue;
            }
            if old_remaining == 0 && new_remaining == 0 {
                // Hunk already consumed; check if a new bare file header (`--- `) or metadata begins.
                flush_hunk(&mut current_file, &mut current_hunk);
                if line.starts_with("--- ") {
                    flush_file(&mut files, &mut current_file, &mut current_hunk);
                    let parsed_old = strip_diff_path_prefix(line.trim_start_matches("--- "));
                    current_file = Some(FileDiff {
                        path: parsed_old.clone().unwrap_or_default(),
                        old_path: parsed_old.clone(),
                        change_kind: if parsed_old.is_none() {
                            FileChangeKind::Added
                        } else {
                            FileChangeKind::Modified
                        },
                        is_binary: false,
                        is_submodule: false,
                        additions: 0,
                        deletions: 0,
                        hunks: Vec::new(),
                    });
                }
                continue;
            }

            if let Some(rest) = line.strip_prefix('+') {
                if hunk.lines.len() < MAX_DIFF_LINES_PER_HUNK {
                    hunk.lines.push(DiffLine {
                        kind: DiffLineKind::Added,
                        old_line: None,
                        new_line: Some(new_cursor),
                        content: rest.to_string(),
                    });
                }
                new_cursor = new_cursor.saturating_add(1);
                new_remaining = new_remaining.saturating_sub(1);
                if let Some(file) = current_file.as_mut() {
                    file.additions = file.additions.saturating_add(1);
                }
            } else if let Some(rest) = line.strip_prefix('-') {
                if hunk.lines.len() < MAX_DIFF_LINES_PER_HUNK {
                    hunk.lines.push(DiffLine {
                        kind: DiffLineKind::Removed,
                        old_line: Some(old_cursor),
                        new_line: None,
                        content: rest.to_string(),
                    });
                }
                old_cursor = old_cursor.saturating_add(1);
                old_remaining = old_remaining.saturating_sub(1);
                if let Some(file) = current_file.as_mut() {
                    file.deletions = file.deletions.saturating_add(1);
                }
            } else if let Some(rest) = line.strip_prefix(' ') {
                if hunk.lines.len() < MAX_DIFF_LINES_PER_HUNK {
                    hunk.lines.push(DiffLine {
                        kind: DiffLineKind::Context,
                        old_line: Some(old_cursor),
                        new_line: Some(new_cursor),
                        content: rest.to_string(),
                    });
                }
                old_cursor = old_cursor.saturating_add(1);
                new_cursor = new_cursor.saturating_add(1);
                old_remaining = old_remaining.saturating_sub(1);
                new_remaining = new_remaining.saturating_sub(1);
            } else if line.is_empty() {
                if hunk.lines.len() < MAX_DIFF_LINES_PER_HUNK {
                    hunk.lines.push(DiffLine {
                        kind: DiffLineKind::Context,
                        old_line: Some(old_cursor),
                        new_line: Some(new_cursor),
                        content: String::new(),
                    });
                }
                old_cursor = old_cursor.saturating_add(1);
                new_cursor = new_cursor.saturating_add(1);
                old_remaining = old_remaining.saturating_sub(1);
                new_remaining = new_remaining.saturating_sub(1);
            } else {
                // Non-diff line terminates current hunk cleanly.
                flush_hunk(&mut current_file, &mut current_hunk);
            }
        }
    }

    flush_file(&mut files, &mut current_file, &mut current_hunk);

    let total_additions = files
        .iter()
        .fold(0_u32, |acc, f| acc.saturating_add(f.additions));
    let total_deletions = files
        .iter()
        .fold(0_u32, |acc, f| acc.saturating_add(f.deletions));

    Ok(CodeReviewDiff {
        base_ref: base_ref.map(str::to_string),
        head_ref: head_ref.map(str::to_string),
        files,
        total_additions,
        total_deletions,
        truncated: truncated.get(),
    })
}

/// Deterministically rank all files in a parsed [`CodeReviewDiff`] by security relevance.
///
/// Linear `O(N)` bounded string matching with zero regular expressions (zero ReDoS risk).
/// Results are sorted by `score DESC`, then `hotspots.len() DESC`, then `file_path ASC`.
#[must_use]
pub fn rank_diff_hotspots(diff: &CodeReviewDiff) -> Vec<HotspotScore> {
    let mut scores: Vec<HotspotScore> = diff.files.iter().map(rank_file_diff_hotspots).collect();
    scores.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.hotspots.len().cmp(&a.hotspots.len()))
            .then_with(|| a.file_path.cmp(&b.file_path))
    });
    scores
}

/// Deterministically rank security hotspots inside a single [`FileDiff`].
#[must_use]
pub fn rank_file_diff_hotspots(file: &FileDiff) -> HotspotScore {
    let path_lower = file.path.to_ascii_lowercase();
    let is_doc_only = is_documentation_path(&path_lower);
    let mut hotspots: Vec<SecurityHotspot> = Vec::new();
    let mut categories: BTreeSet<HotspotCategory> = BTreeSet::new();

    if let Some((cat, base_score, rationale)) = classify_file_path_hotspot(&path_lower) {
        let first_line = file.hunks.first().map_or(1, |h| h.new_start.max(1));
        categories.insert(cat);
        hotspots.push(SecurityHotspot {
            file_path: file.path.clone(),
            line: first_line,
            category: cat,
            score: base_score,
            rationale: rationale.to_string(),
            snippet: truncate_utf8(&file.path, MAX_SNIPPET_BYTES).to_string(),
        });
    }

    if !is_doc_only && !file.is_binary {
        for hunk in &file.hunks {
            for line in &hunk.lines {
                if hotspots.len() >= MAX_HOTSPOTS_PER_FILE {
                    break;
                }
                match line.kind {
                    DiffLineKind::Added => {
                        let line_num = line.new_line.unwrap_or(hunk.new_start.max(1));
                        detect_line_hotspots(
                            &file.path,
                            &path_lower,
                            line_num,
                            &line.content,
                            false,
                            &mut hotspots,
                            &mut categories,
                        );
                    }
                    DiffLineKind::Removed => {
                        // Removing authentication / authorization guards is itself a critical hotspot.
                        let line_num = line.old_line.unwrap_or(hunk.old_start.max(1));
                        detect_line_hotspots(
                            &file.path,
                            &path_lower,
                            line_num,
                            &line.content,
                            true,
                            &mut hotspots,
                            &mut categories,
                        );
                    }
                    DiffLineKind::Context => {}
                }
            }
        }
    }

    finalize_hotspot_score(&file.path, hotspots, categories)
}

/// Deterministically scan a whole source file's UTF-8 content for security hotspots.
#[must_use]
pub fn scan_text_hotspots(file_path: &str, content: &str) -> HotspotScore {
    let path_lower = file_path.to_ascii_lowercase();
    let is_doc_only = is_documentation_path(&path_lower);
    let mut hotspots: Vec<SecurityHotspot> = Vec::new();
    let mut categories: BTreeSet<HotspotCategory> = BTreeSet::new();

    if let Some((cat, base_score, rationale)) = classify_file_path_hotspot(&path_lower) {
        categories.insert(cat);
        hotspots.push(SecurityHotspot {
            file_path: file_path.to_string(),
            line: 1,
            category: cat,
            score: base_score,
            rationale: rationale.to_string(),
            snippet: truncate_utf8(file_path, MAX_SNIPPET_BYTES).to_string(),
        });
    }

    if !is_doc_only {
        for (idx, line) in content.lines().enumerate() {
            if hotspots.len() >= MAX_HOTSPOTS_PER_FILE {
                break;
            }
            let line_num = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            detect_line_hotspots(
                file_path,
                &path_lower,
                line_num,
                line,
                false,
                &mut hotspots,
                &mut categories,
            );
        }
    }

    finalize_hotspot_score(file_path, hotspots, categories)
}

fn finalize_hotspot_score(
    file_path: &str,
    mut hotspots: Vec<SecurityHotspot>,
    categories: BTreeSet<HotspotCategory>,
) -> HotspotScore {
    hotspots.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.rationale.cmp(&b.rationale))
    });
    hotspots.truncate(MAX_HOTSPOTS_PER_FILE);

    let max_score = hotspots.first().map_or(0, |h| h.score);
    let multi_category_bonus = u8::try_from(categories.len().saturating_sub(1))
        .unwrap_or(u8::MAX)
        .saturating_mul(5)
        .min(10);
    let score = if max_score == 0 {
        0
    } else {
        max_score.saturating_add(multi_category_bonus).min(100)
    };

    HotspotScore {
        file_path: file_path.to_string(),
        score,
        categories: categories.into_iter().collect(),
        hotspots,
    }
}

fn is_documentation_path(path_lower: &str) -> bool {
    path_lower.ends_with(".md")
        || path_lower.ends_with(".txt")
        || path_lower.ends_with(".rst")
        || path_lower.ends_with(".adoc")
        || path_lower.starts_with("docs/")
        || path_lower.contains("/docs/")
}

fn classify_file_path_hotspot(path_lower: &str) -> Option<(HotspotCategory, u8, &'static str)> {
    let file_name = path_lower.rsplit('/').next().unwrap_or(path_lower);

    if matches!(
        file_name,
        "cargo.toml"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "requirements.txt"
            | "pyproject.toml"
            | "poetry.lock"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "gemfile"
            | "gemfile.lock"
    ) {
        return Some((
            HotspotCategory::Dependency,
            55,
            "Dependency manifest or lockfile modified",
        ));
    }

    if path_lower.ends_with(".tf")
        || path_lower.ends_with(".tfvars")
        || file_name == "dockerfile"
        || file_name.starts_with("dockerfile.")
        || file_name.starts_with("docker-compose")
        || path_lower.starts_with(".github/workflows/")
        || path_lower.contains("/terraform/")
        || path_lower.contains("/helm/")
        || path_lower.contains("/k8s/")
        || path_lower.contains("/kubernetes/")
    {
        return Some((
            HotspotCategory::IaC,
            65,
            "Infrastructure-as-Code or CI/CD pipeline configuration modified",
        ));
    }

    if is_documentation_path(path_lower) {
        return None;
    }

    if contains_any(
        path_lower,
        &[
            "auth",
            "rbac",
            "oauth",
            "oidc",
            "jwt",
            "session",
            "permission",
            "acl",
            "login",
            "sso",
        ],
    ) {
        return Some((
            HotspotCategory::AuthRbac,
            60,
            "Authentication or authorization module modified",
        ));
    }

    if contains_any(
        path_lower,
        &["crypto", "cipher", "x509", "pkcs", "tls", "kms"],
    ) {
        return Some((
            HotspotCategory::Crypto,
            58,
            "Cryptographic or TLS handling module modified",
        ));
    }

    if path_lower.starts_with("api/")
        || contains_any(
            path_lower,
            &[
                "/api/",
                "route",
                "router",
                "controller",
                "handler",
                "endpoint",
                "graphql",
            ],
        )
    {
        return Some((
            HotspotCategory::RouteHandler,
            50,
            "HTTP or API route handler module modified",
        ));
    }

    None
}

fn detect_line_hotspots(
    file_path: &str,
    path_lower: &str,
    line_num: u32,
    raw_line: &str,
    is_removed: bool,
    hotspots: &mut Vec<SecurityHotspot>,
    categories: &mut BTreeSet<HotspotCategory>,
) {
    let bounded = truncate_utf8(raw_line, MAX_INSPECTED_LINE_BYTES);
    let trimmed = bounded.trim();
    if trimmed.is_empty() {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut sink = HotspotSink {
        hotspots,
        categories,
        file_path,
    };

    // For removed lines, only flag removed authentication / authorization guards.
    if is_removed {
        if contains_any(
            &lower,
            &[
                "require_auth",
                "check_auth",
                "verify_token",
                "verify_jwt",
                "authorize(",
                "has_role",
                "check_permission",
                "is_admin",
                "ensure_authenticated",
                "auth_guard",
            ],
        ) {
            sink.push(
                line_num,
                HotspotCategory::AuthRbac,
                88,
                "Removed authentication or authorization check",
                trimmed,
            );
        }
        return;
    }

    // 1. SQL injection sinks
    let has_sql_keyword = contains_any(
        &lower,
        &[
            "select ",
            "insert into ",
            "update ",
            "delete from ",
            " where ",
        ],
    );
    let has_dynamic_interp = contains_any(
        &lower,
        &[
            "format!(",
            "f\"",
            "f'",
            "${",
            " + ",
            ".push_str(",
            "%s",
            "sprintf(",
        ],
    );
    let has_raw_sql_call = contains_any(
        &lower,
        &[
            "query_raw",
            "execute_raw",
            "raw_sql",
            "sequelize.query",
            "cursor.execute(",
            "db.execute(",
            "db.query(",
            "conn.execute(",
        ],
    );
    if has_sql_keyword && has_dynamic_interp {
        sink.push(
            line_num,
            HotspotCategory::SqlSink,
            95,
            "Dynamic string formatting or concatenation inside SQL query",
            trimmed,
        );
    } else if has_raw_sql_call && (has_dynamic_interp || has_sql_keyword) {
        sink.push(
            line_num,
            HotspotCategory::SqlSink,
            85,
            "Raw SQL execution sink requires parameterization review",
            trimmed,
        );
    }

    // 2. Shell / command execution sinks
    if contains_any(
        &lower,
        &[
            "command::new(",
            "exec.command(",
            "child_process",
            "os.system(",
            "subprocess.",
            "shell=true",
            "popen(",
            "sh -c",
            "bash -c",
            "cmd /c",
            "eval(",
            "new function(",
        ],
    ) {
        sink.push(
            line_num,
            HotspotCategory::ShellSink,
            92,
            "OS command or dynamic code execution sink",
            trimmed,
        );
    }

    // 3. Deserialization sinks
    if contains_any(
        &lower,
        &[
            "pickle.load",
            "yaml.load(",
            "yaml.unsafe_load",
            "marshal.load",
            "objectinputstream",
            "readobject(",
            "unserialize(",
            "binaryformatter",
            "serde_pickle",
            "xml.etree",
            "documentbuilderfactory",
        ],
    ) {
        sink.push(
            line_num,
            HotspotCategory::Deserialization,
            88,
            "Unsafe or untrusted deserialization sink",
            trimmed,
        );
    }

    // 4. Auth / RBAC bypass & sensitive access-control logic
    if contains_any(
        &lower,
        &[
            "skip_auth",
            "bypass_auth",
            "allow_anonymous",
            "permit_all",
            "disable_auth",
            "insecure_disable_signature",
            "alg: none",
            "\"none\"",
            "verify_signature: false",
            "verify_signature=false",
        ],
    ) {
        sink.push(
            line_num,
            HotspotCategory::AuthRbac,
            92,
            "Explicit authentication or signature verification bypass",
            trimmed,
        );
    } else if contains_any(
        &lower,
        &[
            "require_auth",
            "check_permission",
            "has_role",
            "is_admin",
            "verify_jwt",
            "verify_token",
            "authorize(",
            "rbac",
        ],
    ) {
        sink.push(
            line_num,
            HotspotCategory::AuthRbac,
            78,
            "Authentication or RBAC access-control logic modified",
            trimmed,
        );
    }

    // 5. Cryptographic & TLS weaknesses
    if contains_any(
        &lower,
        &[
            "insecure_skip_verify",
            "danger_accept_invalid",
            "rejectunauthorized: false",
            "verify=false",
            "ssl_verify_none",
            "ecb_mode",
            "aes-128-ecb",
            "des_ecb",
            "rc4",
            "md5::",
            "hashlib.md5",
            "sha1::",
            "hashlib.sha1",
            "math.random(",
        ],
    ) {
        sink.push(
            line_num,
            HotspotCategory::Crypto,
            84,
            "Weak cryptographic primitive or disabled TLS certificate validation",
            trimmed,
        );
    }

    // 6. Hardcoded secrets / credential patterns
    if has_secret_indicator(trimmed, &lower) {
        sink.push(
            line_num,
            HotspotCategory::SecretPattern,
            90,
            "Potential hardcoded credential, token, or private key material",
            trimmed,
        );
    }

    // 7. Route handlers / exposed endpoints
    if contains_any(
        &lower,
        &[
            "#[get(",
            "#[post(",
            "#[put(",
            "#[delete(",
            ".route(",
            "app.get(",
            "app.post(",
            "app.put(",
            "app.delete(",
            "router.get(",
            "router.post(",
            "@app.route(",
            "@getmapping",
            "@postmapping",
            "@requestmapping",
            "http.handlefunc(",
        ],
    ) {
        sink.push(
            line_num,
            HotspotCategory::RouteHandler,
            70,
            "External HTTP route or API endpoint definition",
            trimmed,
        );
    }

    // 8. IaC & container privilege misconfigurations
    if contains_any(
        &lower,
        &[
            "0.0.0.0/0",
            "privileged: true",
            "hostnetwork: true",
            "allowprivilegeescalation: true",
            "chmod 777",
            "public-read",
            "\"action\": \"*\"",
            "\"resource\": \"*\"",
        ],
    ) {
        sink.push(
            line_num,
            HotspotCategory::IaC,
            82,
            "Permissive network, container privilege, or IAM wildcard policy",
            trimmed,
        );
    }

    // 9. Dependency source integrity inside manifests
    if (path_lower.ends_with("cargo.toml")
        || path_lower.ends_with("package.json")
        || path_lower.ends_with("requirements.txt"))
        && contains_any(&lower, &["http://", "git+", "git ="])
    {
        sink.push(
            line_num,
            HotspotCategory::Dependency,
            72,
            "Unpinned git or plaintext HTTP dependency source",
            trimmed,
        );
    }
}

struct HotspotSink<'a> {
    hotspots: &'a mut Vec<SecurityHotspot>,
    categories: &'a mut BTreeSet<HotspotCategory>,
    file_path: &'a str,
}

impl HotspotSink<'_> {
    fn push(
        &mut self,
        line: u32,
        category: HotspotCategory,
        score: u8,
        rationale: &str,
        snippet: &str,
    ) {
        if self.hotspots.len() >= MAX_HOTSPOTS_PER_FILE {
            return;
        }
        self.categories.insert(category);
        self.hotspots.push(SecurityHotspot {
            file_path: self.file_path.to_string(),
            line,
            category,
            score,
            rationale: rationale.to_string(),
            snippet: truncate_utf8(snippet, MAX_SNIPPET_BYTES).to_string(),
        });
    }
}

fn has_secret_indicator(original: &str, lower: &str) -> bool {
    if contains_any(
        lower,
        &[
            "-----begin private key-----",
            "-----begin rsa private key-----",
            "-----begin ec private key-----",
            "-----begin openssh private key-----",
            "aws_secret_access_key",
        ],
    ) {
        return true;
    }
    if contains_any(
        original,
        &["AKIA", "ghp_", "gho_", "sk_live_", "xoxb-", "xoxp-"],
    ) {
        return true;
    }
    // Check explicit hardcoded secret assignments like `jwt_secret = "supersecret..."`
    for key in ["jwt_secret", "api_secret", "client_secret", "db_password"] {
        if let Some(pos) = lower.find(key) {
            let after = &lower[pos + key.len()..];
            if (after.contains('=') || after.contains(':'))
                && (after.contains('"') || after.contains('\''))
                && !after.contains("env::var")
                && !after.contains("process.env")
                && !after.contains("os.environ")
            {
                return true;
            }
        }
    }
    false
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn map_cap_escape(rel: &Path, err: io::Error) -> CodeReviewError {
    let msg = err.to_string().to_ascii_lowercase();
    let is_cap_escape = msg.contains("led outside")
        || msg.contains("escape")
        || (err.kind() == io::ErrorKind::PermissionDenied && err.raw_os_error().is_none());
    if is_cap_escape {
        CodeReviewError::PathEscapeBlocked {
            path: rel.display().to_string(),
        }
    } else {
        CodeReviewError::Io(err)
    }
}

/// The files of a folder.
#[derive(Default)]
pub(crate) struct Listing {
    pub files: Vec<String>,
    /// Links, which are not followed.
    pub links: Vec<String>,
    /// Something was left out: past the bound, too deep, not to be opened, or with a name that
    /// is not text.
    pub cut: bool,
}

fn walk_confined_dir(
    dir: &Dir,
    prefix: &str,
    depth: usize,
    cap: usize,
    skip: &dyn Fn(&str) -> bool,
    out: &mut Listing,
) -> Result<(), CodeReviewError> {
    if depth > MAX_REPO_WALK_DEPTH {
        out.cut = true;
        return Ok(());
    }
    for entry_res in dir.entries()? {
        if out.files.len() >= cap {
            out.cut = true;
            break;
        }
        let entry = entry_res?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            out.cut = true;
            continue;
        };
        if name == ".git" {
            continue;
        }
        let ft = entry.file_type()?;
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if ft.is_symlink() {
            out.links.push(rel);
        } else if ft.is_dir() {
            if !skip(&rel) {
                match entry.open_dir() {
                    Ok(sub) => walk_confined_dir(&sub, &rel, depth + 1, cap, skip, out)?,
                    Err(_) => out.cut = true,
                }
            }
        } else if ft.is_file() && !names_penta_secrets(Path::new(name)) {
            out.files.push(rel);
        }
    }
    Ok(())
}

fn parse_git_diff_header_paths(rest: &str) -> (String, String) {
    let trimmed = rest.trim();
    if let Some(idx) = trimmed.find(" b/") {
        let left = trimmed[..idx].trim();
        let right = trimmed[idx + 1..].trim();
        return (
            strip_ab_prefix(&unquote_git_path(left)),
            strip_ab_prefix(&unquote_git_path(right)),
        );
    }
    let mut parts = trimmed.split_whitespace();
    let left = parts.next().unwrap_or("");
    let right = parts.next().unwrap_or(left);
    (
        strip_ab_prefix(&unquote_git_path(left)),
        strip_ab_prefix(&unquote_git_path(right)),
    )
}

fn strip_diff_path_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    // Strip optional trailing timestamp separated by a tab (`--- a/foo\t2026-01-01`).
    let path_part = trimmed.split('\t').next().unwrap_or(trimmed).trim();
    if path_part == "/dev/null" {
        return None;
    }
    Some(strip_ab_prefix(&unquote_git_path(path_part)))
}

fn strip_ab_prefix(path: &str) -> String {
    if let Some(stripped) = path.strip_prefix("a/") {
        stripped.to_string()
    } else if let Some(stripped) = path.strip_prefix("b/") {
        stripped.to_string()
    } else {
        path.to_string()
    }
}

fn unquote_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        trimmed.to_string()
    }
}

fn parse_hunk_header(line: &str, line_no: usize) -> Result<(u32, u32, u32, u32), CodeReviewError> {
    let rest = line
        .strip_prefix("@@ ")
        .ok_or_else(|| CodeReviewError::MalformedDiff {
            line: line_no,
            detail: "hunk header missing leading '@@ '".to_string(),
        })?;
    let end = rest
        .find(" @@")
        .ok_or_else(|| CodeReviewError::MalformedDiff {
            line: line_no,
            detail: "hunk header missing closing ' @@'".to_string(),
        })?;
    let range_spec = &rest[..end];
    let mut parts = range_spec.split_whitespace();
    let old_part = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| CodeReviewError::MalformedDiff {
            line: line_no,
            detail: "hunk header missing '-old' range".to_string(),
        })?;
    let new_part = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .ok_or_else(|| CodeReviewError::MalformedDiff {
            line: line_no,
            detail: "hunk header missing '+new' range".to_string(),
        })?;

    let (old_start, old_count) = parse_range_pair(old_part, line_no)?;
    let (new_start, new_count) = parse_range_pair(new_part, line_no)?;
    Ok((old_start, old_count, new_start, new_count))
}

fn parse_range_pair(spec: &str, line_no: usize) -> Result<(u32, u32), CodeReviewError> {
    if let Some((start_s, count_s)) = spec.split_once(',') {
        let start = start_s
            .parse::<u32>()
            .map_err(|_| CodeReviewError::MalformedDiff {
                line: line_no,
                detail: format!("invalid hunk start '{start_s}'"),
            })?;
        let count = count_s
            .parse::<u32>()
            .map_err(|_| CodeReviewError::MalformedDiff {
                line: line_no,
                detail: format!("invalid hunk count '{count_s}'"),
            })?;
        Ok((start, count))
    } else {
        let start = spec
            .parse::<u32>()
            .map_err(|_| CodeReviewError::MalformedDiff {
                line: line_no,
                detail: format!("invalid hunk line '{spec}'"),
            })?;
        Ok((start, 1))
    }
}

/// Normalize a repository root path before passing it to `git -C`.
///
/// On Windows, `Path::canonicalize` produces verbatim paths (`\\?\C:\...` or
/// `\\?\UNC\server\share\...`) that Git for Windows rejects or misparses in `-C`.
#[must_use]
fn normalize_git_cwd_path(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    let Some(rest) = raw.strip_prefix(r"\\?\") else {
        return path.to_path_buf();
    };
    if rest.is_empty() {
        return path.to_path_buf();
    }
    if let Some((prefix, unc_tail)) = rest.split_at_checked(4)
        && prefix.eq_ignore_ascii_case(r"UNC\")
    {
        if unc_tail.is_empty() {
            return path.to_path_buf();
        }
        return PathBuf::from(format!(r"\\{unc_tail}"));
    }
    PathBuf::from(rest)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_source_folder_holding_penta_own_folder_does_not_give_its_secrets() {
        let home = os::penta_home().unwrap_or_default();
        let saved = home.join("secrets").join("domain-probe");
        assert!(std::fs::create_dir_all(&saved).is_ok());
        assert!(std::fs::write(saved.join(".lock"), "").is_ok());
        assert!(std::fs::write(home.join("domain-probe"), "").is_ok());

        assert!(super::holds_penta_secrets(
            &home,
            std::path::Path::new("secrets/domain-probe/.lock")
        ));
        assert!(!super::holds_penta_secrets(
            &home,
            std::path::Path::new("domain-probe")
        ));
        let _ = std::fs::remove_dir_all(saved);
        let _ = std::fs::remove_file(home.join("domain-probe"));
    }

    use super::*;

    #[test]
    fn normalize_git_cwd_path_strips_windows_verbatim_prefixes() {
        assert_eq!(
            normalize_git_cwd_path(Path::new(
                r"\\?\C:\Users\runneradmin\AppData\Local\Temp\repo"
            )),
            PathBuf::from(r"C:\Users\runneradmin\AppData\Local\Temp\repo")
        );
        assert_eq!(
            normalize_git_cwd_path(Path::new(r"\\?\UNC\server\share\repo")),
            PathBuf::from(r"\\server\share\repo")
        );
        assert_eq!(
            normalize_git_cwd_path(Path::new(r"\\?\unc\server\share\repo")),
            PathBuf::from(r"\\server\share\repo")
        );
        assert_eq!(
            normalize_git_cwd_path(Path::new(r"C:\Users\runneradmin\repo")),
            PathBuf::from(r"C:\Users\runneradmin\repo")
        );
        assert_eq!(
            normalize_git_cwd_path(Path::new(r"\\server\share\repo")),
            PathBuf::from(r"\\server\share\repo")
        );
        assert_eq!(
            normalize_git_cwd_path(Path::new("/tmp/penta/repo")),
            PathBuf::from("/tmp/penta/repo")
        );
        assert_eq!(
            normalize_git_cwd_path(Path::new(r"\\?\")),
            PathBuf::from(r"\\?\")
        );
        assert_eq!(
            normalize_git_cwd_path(Path::new(r"\\?\UNC\")),
            PathBuf::from(r"\\?\UNC\")
        );
        assert_eq!(
            normalize_git_cwd_path(Path::new(r"\\?\äöü\repo")),
            PathBuf::from(r"äöü\repo")
        );
    }
}

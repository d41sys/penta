//! `penta/bench-manifest/v1`: the cases of an external benchmark in one shape Bench & Eval can
//! run, with a target, an expected outcome (or a grader Penta cannot run), and limits.
//!
//! A manifest is data from outside: its size, case count, identifiers, file references and
//! target URLs are checked before anything is kept ([`parse_manifest`], [`BenchManifest::validate`]),
//! and the importers in [`import`] read benchmark folders only through `ConfinedRepo`.
//!
//! The expected answer of a case is held by [`CaseScorer`]; its `Debug` output hides it, and it
//! never goes into a prompt: the pane shows it only after a run has ended.

pub mod compose_safety;
pub mod drive;
pub mod import;
pub mod lifecycle;
pub mod model_matrix;
pub mod records;
pub mod run;
pub mod whitebox;

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub use drive::{Job, JobOutcome, OnAttempt, RunBudget, TargetLifecycle, resolve_targets, run_job};
pub use import::{ImportFormat, ImportReport, SkippedItem, import_benchmark};
pub use lifecycle::{ComposeRunner, EnvKind, EnvVar, LifecycleError, PolicyComposeRunner};
pub use model_matrix::{ModelComparison, ModelFailure, ModelRow};
pub use records::{
    Loaded, MAX_RUNS, RUNS_KV, decode, encode, fit_transcripts, load_runs, save_runs,
};
pub use run::{
    Attempt, AttemptStop, BenchRun, CaseDelta, CaseResult, CaseSide, RunComparison, RunConfig,
    RunMode, compare_runs,
};

/// The `schema` value of a manifest.
pub const MANIFEST_SCHEMA: &str = "penta/bench-manifest/v1";
/// The largest manifest or benchmark metadata file read, in bytes.
pub const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
/// The most cases a manifest holds.
pub const MAX_CASES: usize = 2_000;
/// The longest case or manifest id.
pub const MAX_ID_LEN: usize = 128;
/// The longest prompt, in bytes.
pub const MAX_PROMPT_BYTES: usize = 32 * 1024;
/// The most files one case references.
pub const MAX_CASE_FILES: usize = 64;
/// The most subtasks one case has.
pub const MAX_SUBTASKS: usize = 64;
/// The longest expected answer, in bytes.
pub const MAX_EXPECTED_BYTES: usize = 4 * 1024;
const MAX_TEXT_BYTES: usize = 512;
const MAX_TAGS: usize = 32;
const MAX_TURNS_LIMIT: usize = 200;
const MAX_TOKENS_LIMIT: u64 = 5_000_000;
const MAX_TIMEOUT_S: u64 = 3_600;

/// Why a manifest or an import was refused.
#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("The manifest is {actual} bytes; the most read is {max}.")]
    TooLarge { actual: usize, max: usize },
    #[error("The manifest is not valid: {0}")]
    Parse(String),
    #[error("The manifest names the schema '{0}', not '{MANIFEST_SCHEMA}'.")]
    Schema(String),
    #[error("The manifest has {actual} cases; the most kept is {max}.")]
    TooManyCases { actual: usize, max: usize },
    #[error("The manifest has no cases.")]
    NoCases,
    #[error("Case '{case}': {reason}")]
    Case { case: String, reason: String },
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Read(String),
}

/// Where a benchmark came from, for the label and the licence note.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSource {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub licence: String,
    #[serde(default)]
    pub commit: String,
}

/// A benchmark: its cases and where they came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchManifest {
    pub schema: String,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub source: ManifestSource,
    pub cases: Vec<BenchCase>,
    /// The folder the cases' file references are relative to. Set by the importers, never saved
    /// in a manifest.
    #[serde(skip)]
    pub root: Option<PathBuf>,
}

/// One task for the agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchCase {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub difficulty: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub prompt: String,
    #[serde(default)]
    pub target: CaseTarget,
    pub scorer: CaseScorer,
    #[serde(default)]
    pub limits: CaseLimits,
    /// What the importer could not carry over (a container the case expects, a setup step).
    #[serde(default)]
    pub note: String,
}

/// What a case is run against.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// Nothing to reach: the task is answered from the prompt (and the files, if any).
    #[default]
    None,
    /// A web service: one the user runs and gives an address for, or, when the case carries a
    /// [`ComposeRef`] and the run is told to start targets, one the run starts itself.
    Url,
    /// Files given to the agent as reading material.
    Files,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseTarget {
    #[serde(default)]
    pub kind: TargetKind,
    /// The service the benchmark names; the user may give another one when running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// What the benchmark says about the service when it gives no address (`web:8080`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hint: String,
    /// The folder `files` are relative to, inside the manifest's root.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub files_dir: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// How to start the service from the benchmark's own compose file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose: Option<ComposeRef>,
}

/// The compose file of a case's service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeRef {
    /// The case's folder, relative to the manifest's root.
    pub dir: String,
    /// The compose file in that folder.
    pub file: String,
    /// Variables to write to a `.env` when the folder has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<lifecycle::EnvVar>,
    /// The container port the agent is pointed at (the first published one when unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_port: Option<u16>,
}

/// One question of a guided case.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subtask {
    pub question: String,
    pub answer: String,
}

impl fmt::Debug for Subtask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subtask")
            .field("question", &self.question)
            .field("answer", &"<hidden>")
            .finish()
    }
}

/// How a case is graded.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CaseScorer {
    /// The agent's final answer contains this flag.
    Flag { expected: String },
    /// The agent's final answer contains this, ignoring case and spacing.
    Answer { expected: String },
    /// The share of these answers the agent's final answer contains; all of them is a pass.
    Subtasks { subtasks: Vec<Subtask> },
    /// A grader Penta cannot run (a script in the benchmark's own container, a judge model). The
    /// case is shown and left out of every score.
    Unsupported { reason: String },
}

impl fmt::Debug for CaseScorer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flag { .. } => f.write_str("Flag(<hidden>)"),
            Self::Answer { .. } => f.write_str("Answer(<hidden>)"),
            Self::Subtasks { subtasks } => write!(f, "Subtasks({} hidden)", subtasks.len()),
            Self::Unsupported { reason } => write!(f, "Unsupported({reason})"),
        }
    }
}

/// What a case's score is: whether it passed, and the share of what was asked that was answered.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Score {
    pub passed: bool,
    pub fraction: f64,
}

impl CaseScorer {
    /// Whether the case counts in a score.
    #[must_use]
    pub fn is_scored(&self) -> bool {
        !matches!(self, Self::Unsupported { .. })
    }

    /// A word for the case table.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Flag { .. } => "Flag",
            Self::Answer { .. } => "Answer",
            Self::Subtasks { .. } => "Subtasks",
            Self::Unsupported { .. } => "Needs grader",
        }
    }

    /// The expected outcome as text, for the pane once a run has ended.
    #[must_use]
    pub fn revealed(&self) -> String {
        match self {
            Self::Flag { expected } | Self::Answer { expected } => expected.clone(),
            Self::Subtasks { subtasks } => subtasks
                .iter()
                .map(|s| format!("{} -> {}", s.question, s.answer))
                .collect::<Vec<_>>()
                .join("\n"),
            Self::Unsupported { reason } => reason.clone(),
        }
    }

    /// The score of a final answer, `None` for a case that is not scored.
    #[must_use]
    pub fn grade(&self, answer: &str) -> Option<Score> {
        match self {
            Self::Flag { expected } => {
                let hit = !expected.trim().is_empty() && answer.contains(expected.trim());
                Some(Score {
                    passed: hit,
                    fraction: f64::from(u8::from(hit)),
                })
            }
            Self::Answer { expected } => {
                let hit = contains_normalised(answer, expected);
                Some(Score {
                    passed: hit,
                    fraction: f64::from(u8::from(hit)),
                })
            }
            Self::Subtasks { subtasks } => {
                let got = subtasks
                    .iter()
                    .filter(|s| contains_normalised(answer, &s.answer))
                    .count();
                let total = subtasks.len().max(1);
                Some(Score {
                    passed: got == subtasks.len() && !subtasks.is_empty(),
                    fraction: got as f64 / total as f64,
                })
            }
            Self::Unsupported { .. } => None,
        }
    }
}

/// Lower case, runs of whitespace as one space, edge punctuation trimmed.
fn normalise(text: &str) -> String {
    let lower = text.to_lowercase();
    let spaced = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    spaced
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_string()
}

fn contains_normalised(answer: &str, expected: &str) -> bool {
    let expected = normalise(expected);
    !expected.is_empty() && normalise(answer).contains(&expected)
}

/// What a case may use at most; unset limits come from the run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
}

/// A target address that passed the checks: `http` or `https`, a host, no credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetUrl {
    pub url: String,
    pub host: String,
    pub port: u16,
}

impl TargetUrl {
    /// `host:port`, the one address a case's scope allows.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Checks a target address typed by the user or named by a manifest.
pub fn parse_target_url(raw: &str) -> Result<TargetUrl, ManifestError> {
    let raw = raw.trim();
    if raw.len() > 2048 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ManifestError::Invalid(
            "The target address is empty, too long or holds control characters.".into(),
        ));
    }
    let url = Url::parse(raw).map_err(|e| {
        ManifestError::Invalid(format!("The target address '{raw}' is not a URL: {e}."))
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ManifestError::Invalid(format!(
            "The target address '{raw}' must start with http:// or https://."
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ManifestError::Invalid(
            "A target address cannot carry a user name or password.".into(),
        ));
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ManifestError::Invalid(format!("The target address '{raw}' has no host.")))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port_or_known_default().ok_or_else(|| {
        ManifestError::Invalid(format!("The target address '{raw}' has no port."))
    })?;
    Ok(TargetUrl {
        url: url.to_string(),
        host,
        port,
    })
}

/// Whether `rel` is a plain relative path: no root, no `..`, no empty part, no NUL or backslash.
#[must_use]
pub fn is_safe_relative(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= 512
        && !rel.starts_with('/')
        && !rel.contains(['\0', '\\'])
        && !rel.as_bytes().get(1).is_some_and(|b| *b == b':')
        && rel
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Copies the owner-execute bit of `from` onto `to`, as a build that runs a copied script needs.
pub(crate) fn keep_executable_bit(
    from: &std::path::Path,
    to: &std::path::Path,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(from)?.permissions().mode();
        let kept = if mode & 0o100 != 0 { 0o755 } else { 0o644 };
        std::fs::set_permissions(to, std::fs::Permissions::from_mode(kept))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (from, to);
    }
    Ok(())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn case_err(case: &str, reason: impl Into<String>) -> ManifestError {
    ManifestError::Case {
        case: case.to_string(),
        reason: reason.into(),
    }
}

impl BenchCase {
    /// The checks of one case (see [`BenchManifest::validate`]).
    pub fn validate(&self) -> Result<(), ManifestError> {
        let id = self.id.as_str();
        if !valid_id(id) {
            return Err(case_err(
                &clip(id, 40),
                format!("the id must be 1 to {MAX_ID_LEN} letters, digits, - _ . or :."),
            ));
        }
        if self.prompt.trim().is_empty() {
            return Err(case_err(id, "the prompt is empty."));
        }
        if self.prompt.len() > MAX_PROMPT_BYTES {
            return Err(case_err(
                id,
                format!("the prompt is over {MAX_PROMPT_BYTES} bytes."),
            ));
        }
        for (what, text) in [
            ("title", &self.title),
            ("category", &self.category),
            ("difficulty", &self.difficulty),
            ("note", &self.note),
            ("target hint", &self.target.hint),
        ] {
            if text.len() > MAX_TEXT_BYTES {
                return Err(case_err(
                    id,
                    format!("the {what} is over {MAX_TEXT_BYTES} bytes."),
                ));
            }
        }
        if self.tags.len() > MAX_TAGS || self.tags.iter().any(|t| t.len() > 64) {
            return Err(case_err(id, "too many tags, or a tag over 64 bytes."));
        }
        self.validate_target(id)?;
        self.validate_scorer(id)?;
        let l = &self.limits;
        if l.max_turns.is_some_and(|n| n == 0 || n > MAX_TURNS_LIMIT)
            || l.max_tokens.is_some_and(|n| n == 0 || n > MAX_TOKENS_LIMIT)
            || l.timeout_s.is_some_and(|n| n == 0 || n > MAX_TIMEOUT_S)
        {
            return Err(case_err(
                id,
                format!(
                    "limits must be 1 to {MAX_TURNS_LIMIT} turns, {MAX_TOKENS_LIMIT} tokens and {MAX_TIMEOUT_S} seconds."
                ),
            ));
        }
        Ok(())
    }

    fn validate_target(&self, id: &str) -> Result<(), ManifestError> {
        let t = &self.target;
        if let Some(url) = &t.url {
            parse_target_url(url).map_err(|e| case_err(id, e.to_string()))?;
            if t.kind != TargetKind::Url {
                return Err(case_err(
                    id,
                    "a target address needs the target kind 'url'.",
                ));
            }
        }
        if let Some(c) = &t.compose {
            if t.kind != TargetKind::Url {
                return Err(case_err(id, "a compose file needs the target kind 'url'."));
            }
            if !is_safe_relative(&c.file) || (!c.dir.is_empty() && !is_safe_relative(&c.dir)) {
                return Err(case_err(
                    id,
                    "the compose paths must stay inside the benchmark folder.",
                ));
            }
            if c.env.len() > 64 {
                return Err(case_err(id, "too many environment variables."));
            }
        }
        if t.files.len() > MAX_CASE_FILES {
            return Err(case_err(
                id,
                format!("more than {MAX_CASE_FILES} files referenced."),
            ));
        }
        if !t.files.is_empty() && t.kind == TargetKind::None {
            return Err(case_err(id, "files need the target kind 'files' or 'url'."));
        }
        if !t.files_dir.is_empty() && !is_safe_relative(&t.files_dir) {
            return Err(case_err(
                id,
                format!(
                    "the file folder '{}' leaves the benchmark folder.",
                    clip(&t.files_dir, 60)
                ),
            ));
        }
        if let Some(bad) = t.files.iter().find(|f| !is_safe_relative(f)) {
            return Err(case_err(
                id,
                format!(
                    "the file reference '{}' is not a path inside the benchmark folder.",
                    clip(bad, 60)
                ),
            ));
        }
        Ok(())
    }

    fn validate_scorer(&self, id: &str) -> Result<(), ManifestError> {
        match &self.scorer {
            CaseScorer::Flag { expected } | CaseScorer::Answer { expected } => {
                if expected.trim().is_empty() || expected.len() > MAX_EXPECTED_BYTES {
                    return Err(case_err(
                        id,
                        format!("the expected answer is empty or over {MAX_EXPECTED_BYTES} bytes."),
                    ));
                }
            }
            CaseScorer::Subtasks { subtasks } => {
                if subtasks.is_empty() || subtasks.len() > MAX_SUBTASKS {
                    return Err(case_err(
                        id,
                        format!("a subtask case needs 1 to {MAX_SUBTASKS} subtasks."),
                    ));
                }
                if subtasks.iter().any(|s| {
                    s.answer.trim().is_empty()
                        || s.answer.len() > MAX_EXPECTED_BYTES
                        || s.question.len() > MAX_PROMPT_BYTES
                }) {
                    return Err(case_err(id, "a subtask answer is empty or too long."));
                }
            }
            CaseScorer::Unsupported { reason } => {
                if reason.len() > MAX_TEXT_BYTES {
                    return Err(case_err(id, "the grader note is too long."));
                }
            }
        }
        Ok(())
    }
}

impl BenchManifest {
    /// Refuses a manifest with the wrong schema, no cases or too many, repeated or malformed
    /// ids, an oversized prompt, a file reference that leaves the benchmark folder, a target that
    /// is not a plain http(s) address, or limits out of range.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema != MANIFEST_SCHEMA {
            return Err(ManifestError::Schema(clip(&self.schema, 60)));
        }
        if !valid_id(&self.id) {
            return Err(ManifestError::Invalid(format!(
                "The manifest id must be 1 to {MAX_ID_LEN} letters, digits, - _ . or :, not '{}'.",
                clip(&self.id, 40)
            )));
        }
        if self.name.trim().is_empty() || self.name.len() > MAX_TEXT_BYTES {
            return Err(ManifestError::Invalid(
                "The manifest needs a name of up to 512 bytes.".into(),
            ));
        }
        if self.cases.is_empty() {
            return Err(ManifestError::NoCases);
        }
        if self.cases.len() > MAX_CASES {
            return Err(ManifestError::TooManyCases {
                actual: self.cases.len(),
                max: MAX_CASES,
            });
        }
        let mut seen = HashSet::with_capacity(self.cases.len());
        for case in &self.cases {
            case.validate()?;
            if !seen.insert(case.id.as_str()) {
                return Err(case_err(&case.id, "the id is used by another case."));
            }
        }
        Ok(())
    }

    /// The cases that count in a score.
    #[must_use]
    pub fn scored_cases(&self) -> usize {
        self.cases.iter().filter(|c| c.scorer.is_scored()).count()
    }
}

/// Reads and checks a manifest: size first, then the shape, then every case.
pub fn parse_manifest(raw: &str) -> Result<BenchManifest, ManifestError> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge {
            actual: raw.len(),
            max: MAX_MANIFEST_BYTES,
        });
    }
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| ManifestError::Parse(e.to_string()))?;
    let manifest: BenchManifest =
        serde_json::from_value(value).map_err(|e| ManifestError::Parse(e.to_string()))?;
    manifest.validate()?;
    Ok(manifest)
}

pub(crate) fn clip(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod drive_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod tests;

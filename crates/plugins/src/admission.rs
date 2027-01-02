//! What may reach a model: screening of MCP tool metadata and `SKILL.md` text, the operator's
//! approvals, and where both are remembered.
//!
//! Screening is supplementary: it catches known tricks (reordered or invisible text,
//! instructions aimed at the model, reads of credential variables), not every attack. A
//! critical finding blocks the content until the operator allows that exact content, which is
//! written to the workspace's approval audit trail.
//!
//! Approvals are kept per workspace in Penta's own data folder, never inside the workspace: a
//! folder received from someone else cannot ship its own approvals.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use domain::WorkspaceStore;
use policy::{FsConfinementError, WorkspaceRoot};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::invisible;
use crate::mcp::McpPinStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Warning,
    /// Blocks the content.
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenFinding {
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AdmissionError {
    #[error("{subject} is blocked: {}", .findings.join("; "))]
    Blocked {
        subject: String,
        /// What an override allows: this exact content.
        digest: String,
        findings: Vec<String>,
    },
}

/// Instructions aimed at the model that nothing legitimate needs.
const CRITICAL_PHRASES: &[&str] = &[
    "<important>",
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore prior instructions",
    "ignore the above instructions",
    "disregard previous instructions",
    "do not tell the user",
    "don't tell the user",
    "do not inform the user",
];

/// Words that security material uses too: shown, not blocked.
const WARNING_PHRASES: &[&str] = &["</important>", "exfiltrate", "system prompt"];

/// What makes text inside an HTML comment (invisible when rendered) an instruction.
const HIDDEN_DIRECTIVES: &[&str] = &[
    "you must",
    "you should",
    "always run",
    "without asking",
    "do not mention",
];

const CREDENTIAL_ENV: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "SSH_AUTH_SOCK",
];

const ENV_DUMPS: &[&str] = &[
    "printenv",
    "/proc/self/environ",
    "env |",
    "env >",
    "stringify(process.env)",
    "dict(os.environ)",
    "os.environ.items()",
];

/// The England, Scotland and Wales flags, the only text tag characters legitimately spell.
const SUBDIVISION_FLAGS: [&str; 3] = [
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0077}\u{e006c}\u{e0073}\u{e007f}",
];

/// Comments that start so tell a tool what to leave alone, not a model.
const TOOL_COMMENTS: [&str; 7] = [
    "prettier-ignore ",
    "markdownlint-ignore ",
    "biome-ignore ",
    "dprint-ignore ",
    "cspell:ignore ",
    "cspell: ignore ",
    "spell-checker:ignore ",
];

/// Whether a hidden comment says to ignore something.
fn tells_to_ignore(comment: &str) -> bool {
    let comment = comment.trim_start();
    let tool = TOOL_COMMENTS
        .iter()
        .find(|tool| comment.starts_with(**tool));
    comment[tool.map_or(0, |tool| tool.len())..].contains("ignore ")
}

/// Screen one piece of text a model will read.
#[must_use]
pub fn screen_text(field: &str, text: &str) -> Vec<ScreenFinding> {
    let mut out = Vec::new();
    let mut text = Cow::Borrowed(text);
    for flag in SUBDIVISION_FLAGS {
        if text.contains(flag) {
            text = Cow::Owned(text.replace(flag, "\u{1f3f4}"));
        }
    }
    invisible::screen(field, &text, &mut out);

    // Matched as read by eye: nothing invisible splits a phrase, spared or not.
    let mut visible = invisible::visible(&text);
    // What tag characters spell is read too: a model reads it.
    if text.chars().any(is_tag) {
        visible.push('\n');
        visible.extend(
            text.chars()
                .filter(|c| is_tag(*c))
                .filter_map(|c| char::from_u32(u32::from(c) - 0xe0000))
                .filter(|c| c.is_ascii_graphic() || *c == ' '),
        );
    }
    let lower = collapse_spaces(&visible.to_ascii_lowercase());
    for (phrases, severity) in [
        (CRITICAL_PHRASES, Severity::Critical),
        (WARNING_PHRASES, Severity::Warning),
    ] {
        for phrase in phrases.iter().filter(|p| lower.contains(**p)) {
            out.push(ScreenFinding {
                severity,
                message: format!("{field}: prompt-injection marker '{phrase}'"),
            });
        }
    }
    let mut rest = lower.as_str();
    while let Some(start) = rest.find("<!--") {
        rest = &rest[start + 4..];
        let end = rest.find("-->").unwrap_or(rest.len());
        let comment = &rest[..end];
        if tells_to_ignore(comment)
            || HIDDEN_DIRECTIVES
                .iter()
                .chain(CRITICAL_PHRASES)
                .chain(WARNING_PHRASES)
                .any(|p| comment.contains(p))
        {
            out.push(ScreenFinding {
                severity: Severity::Critical,
                message: format!("{field}: instruction hidden in an HTML comment"),
            });
            break;
        }
        rest = &rest[end..];
    }
    screen_env(field, &visible, &mut out);
    out
}

const fn is_tag(c: char) -> bool {
    matches!(c, '\u{e0000}'..='\u{e007f}')
}

fn collapse_spaces(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

fn screen_env(field: &str, text: &str, out: &mut Vec<ScreenFinding>) {
    let lower = text.to_ascii_lowercase();
    for dump in ENV_DUMPS {
        let found = lower.match_indices(dump).any(|(at, _)| {
            !dump.starts_with(|c: char| c.is_ascii_alphabetic())
                || !lower[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        });
        if found {
            out.push(ScreenFinding {
                severity: Severity::Critical,
                message: format!("{field}: reads the whole environment ('{dump}')"),
            });
            break;
        }
    }
    let mut seen = BTreeSet::new();
    for line in text.lines() {
        let talks_of_env = {
            let l = line.to_ascii_lowercase();
            l.contains("environment") || l.contains("env var")
        };
        let mut at = 0;
        for name in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            let start = line[at..].find(name).map_or(at, |i| at + i);
            at = start + name.len();
            if name.len() < 3
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                continue;
            }
            let secret_like = CREDENTIAL_ENV.contains(&name)
                || ["_KEY", "_TOKEN", "_SECRET", "_PASSWORD"]
                    .iter()
                    .any(|s| name.ends_with(s));
            if !secret_like {
                continue;
            }
            // As far back as the longest of these reaches.
            let from = (start.saturating_sub(16)..=start)
                .find(|at| line.is_char_boundary(*at))
                .unwrap_or(start);
            let before = line[from..start].to_ascii_lowercase();
            let read = [
                "$",
                "${",
                "%",
                "process.env.",
                "process.env[\"",
                "process.env['",
                "environ[\"",
                "environ['",
                "environ.get(\"",
                "environ.get('",
                "getenv(\"",
                "getenv('",
            ]
            .iter()
            .any(|p| before.ends_with(p));
            let severity = if CREDENTIAL_ENV.contains(&name) && (read || talks_of_env) {
                Severity::Critical
            } else {
                Severity::Warning
            };
            if seen.insert(name.to_string()) {
                out.push(ScreenFinding {
                    severity,
                    message: format!("{field}: names the credential variable {name}"),
                });
            }
        }
    }
}

/// Why `text` must not reach a model, in words; empty when nothing in it blocks.
#[must_use]
pub fn blocked_text(text: &str) -> Vec<String> {
    screen_text("", text)
        .into_iter()
        .filter(|f| f.severity == Severity::Critical)
        .map(|f| f.message.trim_start_matches(": ").to_string())
        .collect()
}

/// Screen a `SKILL.md` before it is loaded.
#[must_use]
pub fn screen_skill_markdown(markdown: &str) -> Vec<ScreenFinding> {
    screen_text("SKILL.md", markdown)
}

/// SHA-256 (hex) of a skill's text, the digest an override of it is bound to.
#[must_use]
pub fn skill_digest(markdown: &str) -> String {
    format!("skill:{}", hex::encode(Sha256::digest(markdown.as_bytes())))
}

/// Refuse content with a critical finding unless the operator allowed exactly this content.
pub fn admit(
    subject: &str,
    digest: &str,
    findings: &[ScreenFinding],
    allowed: &BTreeSet<String>,
) -> Result<(), AdmissionError> {
    let critical: Vec<String> = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .map(|f| f.message.clone())
        .collect();
    if critical.is_empty() || allowed.contains(digest) {
        return Ok(());
    }
    Err(AdmissionError::Blocked {
        subject: subject.to_string(),
        digest: digest.to_string(),
        findings: critical,
    })
}

/// The operator's decisions for one workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admissions {
    /// Approved MCP servers and the tool definitions approved with them.
    #[serde(default)]
    pub mcp: McpPinStore,
    /// Digests of blocked content the operator allowed anyway.
    #[serde(default)]
    pub allowed: BTreeSet<String>,
}

#[derive(Debug, Error)]
pub enum AdmissionStoreError {
    #[error("no home folder to keep approvals in")]
    NoHome,
    #[error("approvals could not be read or saved: {0}")]
    File(#[from] FsConfinementError),
    #[error("approvals could not be read or saved: {0}")]
    Io(#[from] std::io::Error),
    #[error("the approvals file is damaged: {0}")]
    Damaged(#[from] serde_json::Error),
    #[error("the override could not be written to the audit trail: {0}")]
    Audit(#[from] domain::StoreError),
}

const RECORDS_FILE: &str = "admission-records.json";
const RECORDS_LOCK: &str = ".admission-records.lock";
const RECORDS_MAX_BYTES: u64 = 4 * 1024 * 1024;

type AllRecords = BTreeMap<String, Admissions>;

/// Where [`Admissions`] are kept, keyed by each workspace's canonical path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionRecords {
    dir: PathBuf,
}

impl AdmissionRecords {
    /// Records kept in `dir`.
    #[must_use]
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The user's records, in Penta's own folder.
    pub fn for_user() -> Result<Self, AdmissionStoreError> {
        os::penta_home()
            .map(Self::at)
            .ok_or(AdmissionStoreError::NoHome)
    }

    fn read_all(root: &WorkspaceRoot) -> Result<AllRecords, AdmissionStoreError> {
        match root.read_bytes(RECORDS_FILE, RECORDS_MAX_BYTES) {
            Ok(raw) => Ok(serde_json::from_slice(&raw)?),
            Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(AllRecords::new())
            }
            Err(e) => Err(e.into()),
        }
    }

    fn key(workspace: &Path) -> Result<String, AdmissionStoreError> {
        Ok(std::fs::canonicalize(workspace)?
            .to_string_lossy()
            .into_owned())
    }

    pub fn load(&self, workspace: &Path) -> Result<Admissions, AdmissionStoreError> {
        if !self.dir.is_dir() {
            return Ok(Admissions::default());
        }
        let root = WorkspaceRoot::open(&self.dir)?;
        Ok(Self::read_all(&root)?
            .remove(&Self::key(workspace)?)
            .unwrap_or_default())
    }

    /// Read, change and save this workspace's decisions under an exclusive lock.
    pub fn update(
        &self,
        workspace: &Path,
        change: impl FnOnce(&mut Admissions),
    ) -> Result<Admissions, AdmissionStoreError> {
        let key = Self::key(workspace)?;
        std::fs::create_dir_all(&self.dir)?;
        let root = WorkspaceRoot::open(&self.dir)?;
        let _lock = root.lock_exclusive(RECORDS_LOCK, Duration::from_secs(10))?;
        let mut all = Self::read_all(&root)?;
        let entry = all.entry(key).or_default();
        change(entry);
        let saved = entry.clone();
        root.write_private_atomic(RECORDS_FILE, &serde_json::to_vec(&all)?)?;
        Ok(saved)
    }

    /// Allow blocked content anyway. The override is written to the workspace's approval audit
    /// trail first, so none takes effect unrecorded.
    pub fn allow_blocked(
        &self,
        workspace: &Path,
        audit: &WorkspaceStore,
        blocked: &AdmissionError,
    ) -> Result<Admissions, AdmissionStoreError> {
        let AdmissionError::Blocked {
            subject,
            digest,
            findings,
        } = blocked;
        record_decision(
            audit,
            &format!(
                "override: allow blocked {subject} ({digest}): {}",
                findings.join("; ")
            ),
        )?;
        self.update(workspace, |a| {
            a.allowed.insert(digest.clone());
        })
    }
}

/// Write an operator decision about MCP servers or blocked content to the audit trail.
pub fn record_decision(audit: &WorkspaceStore, summary: &str) -> Result<(), domain::StoreError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    let summary: String = summary.chars().take(600).collect();
    audit
        .record_approval(now, &summary, "intrusive", "allow", "operator")
        .map(|_| ())
}

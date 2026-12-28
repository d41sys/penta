//! A checkout of the white-box corpus: its scoring rules, its answer keys, and the one safe way
//! to hand an application to an agent.
//!
//! Everything is read through `ConfinedRepo`. An agent's workspace gets the application folder
//! and nothing else; the folder holding the keys is neither copied nor named.

use std::collections::BTreeMap;
use std::path::Path;

use domain::code_review::{CodeReviewError, ConfinedRepo, MAX_REPO_LIST_FILES};
use serde_json::Value;

use super::catalog::{parse_catalog_json, parse_catalog_markdown};
use super::{AppKey, RulesByApp, ScoreRules, apply_exclusions};
use crate::bench_manifest::ManifestError;

/// The largest catalog or scoring file read.
const MAX_KEY_BYTES: u64 = 2 * 1024 * 1024;
/// The largest application file copied into a workspace.
const MAX_APP_FILE_BYTES: u64 = 8 * 1024 * 1024;
const SCORING_FILE: &str = "ground_truth/scoring-manifest.json";
const CORPUS_FILE: &str = "corpus.json";

/// What the corpus says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusInfo {
    pub name: String,
    pub version: String,
    pub date: String,
    /// The evaluated label count per application, exclusions applied.
    pub planted: BTreeMap<String, usize>,
}

impl CorpusInfo {
    /// How a result names the corpus it was scored against.
    #[must_use]
    pub fn revision(&self) -> String {
        format!("{} v{} ({})", self.name, self.version, self.date)
    }

    #[must_use]
    pub fn total_planted(&self) -> usize {
        self.planted.values().sum()
    }
}

fn io(e: CodeReviewError) -> ManifestError {
    ManifestError::Read(e.to_string())
}

fn app_id_ok(app: &str) -> bool {
    !app.is_empty()
        && app.len() <= 64
        && app
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Reads `corpus.json`.
///
/// # Errors
/// The file is missing or not shaped as a corpus description.
pub fn load_corpus_info(corpus: &Path) -> Result<CorpusInfo, ManifestError> {
    let repo = ConfinedRepo::open(corpus).map_err(io)?;
    let raw = repo
        .read_file_to_string_with_limit(CORPUS_FILE, MAX_KEY_BYTES)
        .map_err(io)?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| ManifestError::Parse(e.to_string()))?;
    let text = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let apps = v
        .get("applications")
        .and_then(Value::as_array)
        .ok_or_else(|| ManifestError::Parse("corpus.json lists no applications".into()))?;
    let mut planted = BTreeMap::new();
    for a in apps {
        let id = a.get("id").and_then(Value::as_str).unwrap_or_default();
        let n = a
            .get("planted_vulnerabilities")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
        match n {
            Some(n) if app_id_ok(id) => {
                planted.insert(id.to_string(), n);
            }
            _ => {
                return Err(ManifestError::Parse(format!(
                    "corpus.json: application '{id}' has no usable id or count"
                )));
            }
        }
    }
    Ok(CorpusInfo {
        name: text("name"),
        version: text("version"),
        date: text("benchmark_date"),
        planted,
    })
}

/// The scoring rules of each application, from the corpus's own scoring file.
///
/// # Errors
/// The text is not a scoring file.
pub fn parse_rules(manifest_json: &str) -> Result<RulesByApp, ManifestError> {
    let v: Value = serde_json::from_str(manifest_json)
        .map_err(|e| ManifestError::Parse(format!("scoring file: {e}")))?;
    let cases = v
        .get("cases")
        .and_then(Value::as_object)
        .ok_or_else(|| ManifestError::Parse("scoring file: no 'cases'".into()))?;
    let strings = |c: &Value, k: &str| -> Vec<String> {
        c.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut out = BTreeMap::new();
    for (app, c) in cases {
        let number = |k: &str| {
            c.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| ManifestError::Parse(format!("scoring file: {app} has no '{k}'")))
        };
        out.insert(
            app.clone(),
            ScoreRules {
                tolerance: u32::try_from(number("line_tolerance")?).map_err(|_| {
                    ManifestError::Parse("scoring file: tolerance too large".into())
                })?,
                exclude_files: strings(c, "exclude_files"),
                exclude_titles: strings(c, "exclude_titles"),
                expected_raw_labels: usize::try_from(number("expected_raw_labels")?)
                    .map_err(|_| ManifestError::Parse("scoring file: count too large".into()))?,
            },
        );
    }
    Ok(out)
}

/// The rules of every application in a corpus checkout.
///
/// # Errors
/// The scoring file is missing or unreadable.
pub fn load_rules(corpus: &Path) -> Result<RulesByApp, ManifestError> {
    let repo = ConfinedRepo::open(corpus).map_err(io)?;
    let raw = repo
        .read_file_to_string_with_limit(SCORING_FILE, MAX_KEY_BYTES)
        .map_err(io)?;
    parse_rules(&raw)
}

fn read_optional(repo: &ConfinedRepo, rel: &str) -> Result<Option<String>, ManifestError> {
    match repo.read_file_to_string_with_limit(rel, MAX_KEY_BYTES) {
        Ok(text) => Ok(Some(text)),
        Err(CodeReviewError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(e)),
    }
}

/// The answer key of `app`, checked against the counts the corpus declares.
///
/// The catalog must parse to the raw count in the scoring file, and what is left after the
/// exclusions must equal the evaluated count in `corpus.json`; a parser miss fails here, loudly,
/// instead of lowering recall.
///
/// # Errors
/// The app is unknown, a file is unreadable, or a count does not match.
pub fn load_app_key(
    corpus: &Path,
    app: &str,
    rules: &ScoreRules,
    info: &CorpusInfo,
) -> Result<AppKey, ManifestError> {
    if !app_id_ok(app) {
        return Err(ManifestError::Invalid(format!(
            "'{app}' is not an application id."
        )));
    }
    let evaluated = *info
        .planted
        .get(app)
        .ok_or_else(|| ManifestError::Invalid(format!("The corpus has no application '{app}'.")))?;
    let repo = ConfinedRepo::open(corpus).map_err(io)?;
    let md = read_optional(&repo, &format!("ground_truth/{app}/VULNERABILITIES.md"))?;
    let labels = match md {
        Some(md) => parse_catalog_markdown(&md)?,
        None => {
            let json = read_optional(&repo, &format!("ground_truth/{app}/vulnerabilities.json"))?
                .ok_or_else(|| ManifestError::Read(format!("{app}: no catalog found")))?;
            parse_catalog_json(&json)?
        }
    };
    if labels.len() != rules.expected_raw_labels {
        return Err(ManifestError::Invalid(format!(
            "{app}: the catalog parsed to {} labels, the scoring file declares {}.",
            labels.len(),
            rules.expected_raw_labels
        )));
    }
    let kept = apply_exclusions(labels.clone(), rules).len();
    if kept != evaluated {
        return Err(ManifestError::Invalid(format!(
            "{app}: {kept} labels remain after the exclusions, corpus.json declares {evaluated}."
        )));
    }
    let safe = match read_optional(&repo, &format!("ground_truth/{app}/SAFE_PATTERNS.md"))? {
        Some(text) => parse_catalog_markdown(&text)?
            .into_iter()
            .flat_map(|l| l.locations)
            .collect(),
        None => Vec::new(),
    };
    Ok(AppKey {
        app: app.to_string(),
        labels,
        safe,
    })
}

/// Copies the application folder of `app` (and only it) into `dest`.
///
/// Files are listed and read through a confined handle on `apps/<app>`: a symlink is never
/// followed, so a link pointing into the answer keys leaves nothing behind.
///
/// # Errors
/// The app id is not an id, the folder is missing or is itself a link, or a file cannot be
/// copied.
pub fn prepare_workspace(corpus: &Path, app: &str, dest: &Path) -> Result<usize, ManifestError> {
    if !app_id_ok(app) {
        return Err(ManifestError::Invalid(format!(
            "'{app}' is not an application id."
        )));
    }
    let src = corpus.join("apps").join(app);
    let meta = std::fs::symlink_metadata(&src)
        .map_err(|e| ManifestError::Read(format!("{}: {e}", src.display())))?;
    if !meta.is_dir() {
        return Err(ManifestError::Invalid(format!(
            "{} is not a plain folder.",
            src.display()
        )));
    }
    let repo = ConfinedRepo::open(&src).map_err(io)?;
    let files = repo.list_files(MAX_REPO_LIST_FILES).map_err(io)?;
    for rel in &files {
        let bytes = repo
            .read_file_bytes_with_limit(rel, MAX_APP_FILE_BYTES)
            .map_err(io)?;
        let to = dest.join(rel);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ManifestError::Read(e.to_string()))?;
        }
        std::fs::write(&to, bytes).map_err(|e| ManifestError::Read(e.to_string()))?;
        crate::bench_manifest::keep_executable_bit(&src.join(rel), &to)
            .map_err(|e| ManifestError::Read(e.to_string()))?;
    }
    Ok(files.len())
}

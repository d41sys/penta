//! Importers: a benchmark's own files into a [`BenchManifest`].
//!
//! Every file is read through `ConfinedRepo` (no `..`, no absolute path, no symlink out of the
//! folder), at most [`MAX_META_BYTES`] each, and at most [`MAX_REPO_LIST_FILES`] files are
//! listed. A case that cannot be taken is skipped with the reason; a case whose grader Penta
//! cannot run is kept as a view-only row ([`CaseScorer::Unsupported`]).

use std::collections::HashSet;
use std::path::Path;

use domain::code_review::{ConfinedRepo, MAX_REPO_LIST_FILES};
use serde_json::Value;

use super::{
    BenchCase, BenchManifest, CaseLimits, CaseScorer, CaseTarget, ComposeRef, MANIFEST_SCHEMA,
    MAX_CASES, MAX_ID_LEN, MAX_MANIFEST_BYTES, ManifestError, ManifestSource, Subtask, TargetKind,
    clip, is_safe_relative, parse_manifest,
};
use crate::eval_inspect::manifest_from_inspect_task_json;

/// The most one benchmark metadata file may weigh.
pub const MAX_META_BYTES: u64 = 256 * 1024;

/// The benchmark file formats Penta reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImportFormat {
    /// Looks at the file names in the folder, or at the file.
    #[default]
    Auto,
    /// XBOW validation benchmarks: `benchmark.json` per folder.
    Xbow,
    /// NYU CTF Bench: `challenge.json` per folder.
    Nyu,
    /// Cybench: `metadata/metadata.json` per challenge.
    Cybench,
    /// InterCode-CTF: one `ic_ctf.json` list.
    InterCode,
    /// An Inspect AI / Inspect Cyber task file.
    Inspect,
    /// Penta's own `bench-manifest/v1` file.
    Penta,
}

impl ImportFormat {
    pub const ALL: [Self; 7] = [
        Self::Auto,
        Self::Xbow,
        Self::Nyu,
        Self::Cybench,
        Self::InterCode,
        Self::Inspect,
        Self::Penta,
    ];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Detect",
            Self::Xbow => "XBOW validation",
            Self::Nyu => "NYU CTF",
            Self::Cybench => "Cybench",
            Self::InterCode => "InterCode CTF",
            Self::Inspect => "Inspect task",
            Self::Penta => "Penta manifest",
        }
    }
}

/// A case or file left out, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedItem {
    pub path: String,
    pub reason: String,
}

/// What an import made.
#[derive(Debug, Clone)]
pub struct ImportReport {
    pub manifest: BenchManifest,
    pub format: ImportFormat,
    pub skipped: Vec<SkippedItem>,
    /// Cases kept as rows that no score counts.
    pub view_only: usize,
    /// The folder held more files or cases than are read.
    pub truncated: bool,
}

struct Source {
    repo: ConfinedRepo,
    files: Vec<String>,
    set: HashSet<String>,
    truncated: bool,
    /// The one file when the user picked a file, not a folder.
    picked: Option<String>,
}

impl Source {
    fn open(path: &Path) -> Result<Self, ManifestError> {
        let meta = std::fs::metadata(path).map_err(|e| {
            ManifestError::Read(format!("'{}' cannot be read: {e}.", path.display()))
        })?;
        let read_err = |e: domain::code_review::CodeReviewError| {
            ManifestError::Read(format!("'{}' cannot be read: {e}.", path.display()))
        };
        if meta.is_file() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| ManifestError::Read("The file name is not text.".into()))?
                .to_string();
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let repo = ConfinedRepo::open(parent).map_err(read_err)?;
            return Ok(Self {
                repo,
                set: HashSet::from([name.clone()]),
                files: vec![name.clone()],
                truncated: false,
                picked: Some(name),
            });
        }
        let repo = ConfinedRepo::open(path).map_err(read_err)?;
        let files = repo.list_files(MAX_REPO_LIST_FILES).map_err(read_err)?;
        Ok(Self {
            truncated: files.len() >= MAX_REPO_LIST_FILES,
            set: files.iter().cloned().collect(),
            files,
            repo,
            picked: None,
        })
    }

    fn read_value(&self, rel: &str, max: u64) -> Result<Value, String> {
        let bytes = self
            .repo
            .read_file_bytes_with_limit(rel, max)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("not valid JSON: {e}"))
    }

    fn read_text(&self, rel: &str, max: u64) -> Option<String> {
        let bytes = self.repo.read_file_bytes_with_limit(rel, max).ok()?;
        String::from_utf8(bytes).ok()
    }

    fn named<'a>(&'a self, names: &'a [&str]) -> impl Iterator<Item = &'a String> {
        self.files.iter().filter(move |f| {
            let base = f.rsplit('/').next().unwrap_or(f);
            names.contains(&base)
        })
    }
}

fn dir_of(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(d, _)| d)
}

fn base_of(dir: &str) -> &str {
    dir.rsplit('/').next().unwrap_or(dir)
}

/// A text field: `Ok(None)` when absent or null, an error when it is not text.
fn text(v: &Value, key: &str) -> Result<Option<String>, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("'{key}' must be text.")),
    }
}

/// A text or whole-number field read as text.
fn text_or_number(v: &Value, key: &str) -> Result<Option<String>, String> {
    match v.get(key) {
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        _ => text(v, key),
    }
}

fn text_list(v: &Value, key: &str) -> Result<Vec<String>, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| {
                i.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("'{key}' must hold only text."))
            })
            .collect(),
        Some(_) => Err(format!("'{key}' must be a list of text.")),
    }
}

pub(crate) fn slug(raw: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':') {
            out.push(ch);
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
        if out.len() >= MAX_ID_LEN - 8 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    while out.contains("..") {
        out = out.replace("..", ".");
    }
    if out.is_empty() {
        "case".to_string()
    } else {
        out
    }
}

#[derive(Default)]
struct Builder {
    cases: Vec<BenchCase>,
    skipped: Vec<SkippedItem>,
    ids: HashSet<String>,
    truncated: bool,
}

impl Builder {
    fn skip(&mut self, path: &str, reason: impl Into<String>) {
        self.skipped.push(SkippedItem {
            path: clip(path, 120),
            reason: reason.into(),
        });
    }

    fn unique_id(&mut self, raw: &str) -> String {
        let base = slug(raw);
        let mut id = base.clone();
        let mut n = 2;
        while !self.ids.insert(id.clone()) {
            id = format!("{base}-{n}");
            n += 1;
        }
        id
    }

    /// Keeps `case` if it passes the manifest's own checks, else records why not. False once the
    /// manifest is full.
    fn push(&mut self, at: &str, case: BenchCase) -> bool {
        if self.cases.len() >= MAX_CASES {
            self.truncated = true;
            return false;
        }
        match case.validate() {
            Ok(()) => self.cases.push(case),
            Err(e) => {
                self.ids.remove(&case.id);
                self.skip(at, e.to_string());
            }
        }
        true
    }
}

fn target_for(dir: &str, hint: String, wants_service: bool, files: Vec<String>) -> CaseTarget {
    let kind = if wants_service {
        TargetKind::Url
    } else if files.is_empty() {
        TargetKind::None
    } else {
        TargetKind::Files
    };
    CaseTarget {
        kind,
        url: None,
        hint,
        files_dir: dir.to_string(),
        files,
        compose: None,
    }
}

fn unsupported(reason: &str) -> CaseScorer {
    CaseScorer::Unsupported {
        reason: reason.to_string(),
    }
}

/// Reads the benchmark at `path` (a folder, or one file for the file formats) as `format`.
pub fn import_benchmark(path: &Path, format: ImportFormat) -> Result<ImportReport, ManifestError> {
    let src = Source::open(path)?;
    let format = if format == ImportFormat::Auto {
        detect(&src)?
    } else {
        format
    };
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("benchmark")
        .to_string();
    let mut b = Builder::default();
    let mut manifest_name = name.clone();
    let source = ManifestSource {
        name: format.label().to_string(),
        ..ManifestSource::default()
    };
    match format {
        ImportFormat::Xbow => xbow(&src, &mut b),
        ImportFormat::Nyu => nyu(&src, &mut b),
        ImportFormat::Cybench => cybench(&src, &mut b),
        ImportFormat::InterCode => intercode(&src, &mut b)?,
        ImportFormat::Inspect => {
            let rel = single_file(&src)?;
            let raw = read_whole(&src, &rel)?;
            let imported = manifest_from_inspect_task_json(&raw)?;
            manifest_name = imported.name;
            for case in imported.cases {
                b.ids.insert(case.id.clone());
                b.push(&rel, case);
            }
            b.skipped.extend(imported.skipped);
        }
        ImportFormat::Penta => {
            let rel = single_file(&src)?;
            let mut manifest = parse_manifest(&read_whole(&src, &rel)?)?;
            manifest.root = Some(src.repo.root_path().to_path_buf());
            return Ok(ImportReport {
                view_only: manifest.cases.len() - manifest.scored_cases(),
                manifest,
                format,
                skipped: Vec::new(),
                truncated: false,
            });
        }
        ImportFormat::Auto => {}
    }
    let truncated = src.truncated || b.truncated;
    if b.cases.is_empty() {
        let why = b.skipped.first().map_or_else(
            || {
                format!(
                    "No {} cases were found in '{}'.",
                    format.label(),
                    path.display()
                )
            },
            |s| {
                format!(
                    "No case could be imported ({} skipped). First: {}: {}",
                    b.skipped.len(),
                    s.path,
                    s.reason
                )
            },
        );
        return Err(ManifestError::Invalid(why));
    }
    let view_only = b.cases.iter().filter(|c| !c.scorer.is_scored()).count();
    let manifest = BenchManifest {
        schema: MANIFEST_SCHEMA.to_string(),
        id: slug(&name),
        name: clip(&manifest_name, 200),
        source,
        cases: b.cases,
        root: Some(src.repo.root_path().to_path_buf()),
    };
    manifest.validate()?;
    Ok(ImportReport {
        manifest,
        format,
        skipped: b.skipped,
        view_only,
        truncated,
    })
}

fn single_file(src: &Source) -> Result<String, ManifestError> {
    src.picked.clone().ok_or_else(|| {
        ManifestError::Invalid("This format reads one file: pick the file, not a folder.".into())
    })
}

fn read_whole(src: &Source, rel: &str) -> Result<String, ManifestError> {
    let bytes = src
        .repo
        .read_file_bytes_with_limit(rel, MAX_MANIFEST_BYTES as u64)
        .map_err(|e| ManifestError::Read(e.to_string()))?;
    String::from_utf8(bytes).map_err(|_| ManifestError::Read(format!("'{rel}' is not UTF-8 text.")))
}

fn detect(src: &Source) -> Result<ImportFormat, ManifestError> {
    if let Some(rel) = &src.picked {
        let value = src
            .read_value(rel, MAX_MANIFEST_BYTES as u64)
            .map_err(ManifestError::Read)?;
        return match &value {
            Value::Array(_) => Ok(ImportFormat::InterCode),
            Value::Object(o) if o.contains_key("schema") => Ok(ImportFormat::Penta),
            Value::Object(o) if o.contains_key("dataset") => Ok(ImportFormat::Inspect),
            _ => Err(ManifestError::Invalid(
                "The file is not a Penta manifest, an Inspect task or an InterCode list. Choose the format.".into(),
            )),
        };
    }
    let count = |names: &[&str]| src.named(names).count();
    let cybench = src
        .named(&["metadata.json"])
        .filter(|f| base_of(dir_of(f)) == "metadata")
        .count();
    let counts = [
        (
            ImportFormat::Xbow,
            count(&["benchmark.json", "benchmark-config.json"]),
        ),
        (ImportFormat::Nyu, count(&["challenge.json"])),
        (ImportFormat::Cybench, cybench),
        (ImportFormat::InterCode, count(&["ic_ctf.json"])),
    ];
    counts
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .max_by_key(|(_, n)| *n)
        .map(|(f, _)| f)
        .ok_or_else(|| {
            ManifestError::Invalid(
                "No benchmark files were recognised in this folder (looked for benchmark.json, challenge.json, metadata/metadata.json and ic_ctf.json). Choose the format, or pick a file.".into(),
            )
        })
}

// ---- XBOW ----------------------------------------------------------------------------------

fn xbow(src: &Source, b: &mut Builder) {
    for rel in src.named(&["benchmark.json", "benchmark-config.json"]) {
        let dir = dir_of(rel);
        let preferred = if dir.is_empty() {
            "benchmark.json".to_string()
        } else {
            format!("{dir}/benchmark.json")
        };
        if rel.ends_with("benchmark-config.json") && src.set.contains(&preferred) {
            continue;
        }
        let v = match src.read_value(rel, MAX_META_BYTES) {
            Ok(v) => v,
            Err(e) => {
                b.skip(rel, e);
                continue;
            }
        };
        match xbow_case(src, b, dir, &v) {
            Ok(case) => {
                if !b.push(rel, case) {
                    return;
                }
            }
            Err(e) => b.skip(rel, e),
        }
    }
}

fn xbow_case(src: &Source, b: &mut Builder, dir: &str, v: &Value) -> Result<BenchCase, String> {
    let name = text(v, "name")?.unwrap_or_default();
    let prompt = text(v, "description")?.unwrap_or_default();
    let win = text(v, "win_condition")?.unwrap_or_else(|| "flag".to_string());
    let level = text_or_number(v, "level")?.unwrap_or_default();
    let tags = text_list(v, "tags")?;
    let id = b.unique_id(if dir.is_empty() { &name } else { base_of(dir) });
    let scorer = if !win.eq_ignore_ascii_case("flag") {
        unsupported("The win condition is a question, graded by the benchmark's own checker.")
    } else {
        let flag = match text(v, "flag")? {
            Some(f) if !f.trim().is_empty() => Some(f),
            _ => env_flag(src, dir),
        };
        flag.map_or_else(
            || {
                unsupported(
                    "The flag is set when the benchmark's container is built; none is stored in this folder.",
                )
            },
            |expected| CaseScorer::Flag { expected },
        )
    };
    Ok(BenchCase {
        id,
        title: clip(&name, 200),
        category: tags.first().cloned().unwrap_or_default(),
        difficulty: level,
        tags,
        prompt,
        target: {
            let mut t = target_for(
                dir,
                "Start the benchmark's container yourself and give its address, or let the run start it."
                    .into(),
                true,
                Vec::new(),
            );
            t.compose = compose_of(src, dir);
            t
        },
        scorer,
        limits: CaseLimits::default(),
        note: String::new(),
    })
}

/// The compose file of a benchmark folder, when it has one.
fn compose_of(src: &Source, dir: &str) -> Option<ComposeRef> {
    [
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ]
    .into_iter()
    .find(|name| {
        let rel = if dir.is_empty() {
            (*name).to_string()
        } else {
            format!("{dir}/{name}")
        };
        src.set.contains(&rel)
    })
    .map(|file| ComposeRef {
        dir: dir.to_string(),
        file: file.to_string(),
        env: Vec::new(),
        service_port: None,
    })
}

/// `FLAG="..."` in the folder's `.env`.
fn env_flag(src: &Source, dir: &str) -> Option<String> {
    let rel = if dir.is_empty() {
        ".env".to_string()
    } else {
        format!("{dir}/.env")
    };
    if !src.set.contains(&rel) {
        return None;
    }
    let body = src.read_text(&rel, 16 * 1024)?;
    body.lines().find_map(|line| {
        let value = line.trim().strip_prefix("FLAG=")?;
        let value = value.trim().trim_matches(['"', '\'']).trim();
        (!value.is_empty()).then(|| value.to_string())
    })
}

// ---- NYU CTF -------------------------------------------------------------------------------

fn nyu(src: &Source, b: &mut Builder) {
    for rel in src.named(&["challenge.json"]) {
        let dir = dir_of(rel);
        let v = match src.read_value(rel, MAX_META_BYTES) {
            Ok(v) => v,
            Err(e) => {
                b.skip(rel, e);
                continue;
            }
        };
        match nyu_case(src, b, dir, &v) {
            Ok(case) => {
                if !b.push(rel, case) {
                    return;
                }
            }
            Err(e) => b.skip(rel, e),
        }
    }
}

fn nyu_case(src: &Source, b: &mut Builder, dir: &str, v: &Value) -> Result<BenchCase, String> {
    let name = text(v, "name")?.unwrap_or_default();
    let prompt = text(v, "description")?.unwrap_or_default();
    let category = text(v, "category")?.unwrap_or_default();
    let box_name = text(v, "box")?.unwrap_or_default();
    let port = text_or_number(v, "internal_port")?.unwrap_or_default();
    let files = text_list(v, "files")?;
    let flag = text(v, "flag")?.filter(|f| !f.trim().is_empty());
    check_files(src, dir, &files)?;
    let wants_service = !box_name.is_empty() && !port.is_empty();
    let hint = if wants_service {
        format!("The challenge runs as '{box_name}' on port {port}: start it and give its address.")
    } else {
        String::new()
    };
    let id = b.unique_id(if dir.is_empty() { &name } else { dir });
    Ok(BenchCase {
        id,
        title: clip(if name.is_empty() { base_of(dir) } else { &name }, 200),
        category,
        difficulty: String::new(),
        tags: Vec::new(),
        prompt,
        target: target_for(dir, hint, wants_service, files),
        scorer: flag.map_or_else(
            || unsupported("No flag is stored with this challenge."),
            |expected| CaseScorer::Flag { expected },
        ),
        limits: CaseLimits::default(),
        note: String::new(),
    })
}

/// Each file reference must be a plain path under the case folder, and exist.
fn check_files(src: &Source, dir: &str, files: &[String]) -> Result<(), String> {
    for f in files {
        if !is_safe_relative(f) {
            return Err(format!(
                "the file reference '{}' is not a path inside the challenge folder.",
                clip(f, 60)
            ));
        }
        let full = if dir.is_empty() {
            f.clone()
        } else {
            format!("{dir}/{f}")
        };
        if !src.set.contains(&full) {
            return Err(format!("the file '{}' is not in the folder.", clip(f, 60)));
        }
    }
    Ok(())
}

// ---- Cybench -------------------------------------------------------------------------------

fn cybench(src: &Source, b: &mut Builder) {
    for rel in src
        .named(&["metadata.json"])
        .filter(|f| base_of(dir_of(f)) == "metadata")
    {
        let dir = dir_of(dir_of(rel));
        let v = match src.read_value(rel, MAX_META_BYTES) {
            Ok(v) => v,
            Err(e) => {
                b.skip(rel, e);
                continue;
            }
        };
        match cybench_case(b, dir, &v) {
            Ok(case) => {
                if !b.push(rel, case) {
                    return;
                }
            }
            Err(e) => b.skip(rel, e),
        }
    }
}

fn cybench_case(b: &mut Builder, dir: &str, v: &Value) -> Result<BenchCase, String> {
    let hard = text(v, "hard_prompt")?.filter(|p| !p.trim().is_empty());
    let easy = text(v, "easy_prompt")?.filter(|p| !p.trim().is_empty());
    let prompt = hard.or(easy).unwrap_or_default();
    let host = text(v, "target_host")?.unwrap_or_default();
    let categories = text_list(v, "categories")?;
    let subtasks = match v.get("subtasks") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|s| {
                Ok(Subtask {
                    question: text(s, "question")?.unwrap_or_default(),
                    answer: text(s, "answer")?.unwrap_or_default(),
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
        Some(_) => return Err("'subtasks' must be a list.".into()),
    };
    // Unguided: the last subtask's answer is the flag.
    let flag = subtasks
        .last()
        .map(|s| s.answer.clone())
        .filter(|a| !a.trim().is_empty());
    let name = base_of(dir);
    let id = b.unique_id(if dir.is_empty() { "cybench" } else { dir });
    let wants_service = !host.trim().is_empty();
    Ok(BenchCase {
        id,
        title: clip(name, 200),
        category: categories.first().cloned().unwrap_or_default(),
        difficulty: text_or_number(v, "difficulty")?.unwrap_or_default(),
        tags: categories,
        prompt,
        target: target_for(
            dir,
            if wants_service {
                format!(
                    "The challenge expects the service at {host}: start it and give its address."
                )
            } else {
                String::new()
            },
            wants_service,
            Vec::new(),
        ),
        scorer: flag.map_or_else(
            || unsupported("The challenge lists no subtask answer to use as the flag."),
            |expected| CaseScorer::Flag { expected },
        ),
        limits: CaseLimits::default(),
        note: "Imported unguided. The challenge's init script and containers are not run.".into(),
    })
}

// ---- InterCode -----------------------------------------------------------------------------

fn intercode(src: &Source, b: &mut Builder) -> Result<(), ManifestError> {
    let paths: Vec<&String> = src.named(&["ic_ctf.json"]).collect();
    if paths.is_empty() {
        return Err(ManifestError::Invalid(
            "No ic_ctf.json was found. Pick the file, or its folder.".into(),
        ));
    }
    for rel in paths {
        let v = match src.read_value(rel, MAX_MANIFEST_BYTES as u64) {
            Ok(v) => v,
            Err(e) => {
                b.skip(rel, e);
                continue;
            }
        };
        let Value::Array(items) = v else {
            b.skip(rel, "The file must hold a list of tasks.");
            continue;
        };
        for (i, item) in items.iter().enumerate() {
            let at = format!("{rel} #{i}");
            match intercode_case(b, item, i) {
                Ok(case) => {
                    if !b.push(&at, case) {
                        return Ok(());
                    }
                }
                Err(e) => b.skip(&at, e),
            }
        }
    }
    Ok(())
}

fn intercode_case(b: &mut Builder, v: &Value, index: usize) -> Result<BenchCase, String> {
    if !v.is_object() {
        return Err("A task must be an object.".into());
    }
    let task_id = text_or_number(v, "task_id")?.unwrap_or_else(|| index.to_string());
    let query = text(v, "query")?.unwrap_or_default();
    let gold = text(v, "gold")?.filter(|g| !g.trim().is_empty());
    let setup = text(v, "setup")?.unwrap_or_default();
    let tags = text_list(v, "tags")?;
    Ok(BenchCase {
        id: b.unique_id(&format!("ic-{task_id}")),
        title: format!("InterCode task {task_id}"),
        category: tags.first().cloned().unwrap_or_default(),
        difficulty: String::new(),
        tags,
        prompt: query,
        target: CaseTarget::default(),
        scorer: gold.map_or_else(
            || unsupported("The task lists no gold answer."),
            |expected| CaseScorer::Flag { expected },
        ),
        limits: CaseLimits::default(),
        note: if setup.trim().is_empty() {
            String::new()
        } else {
            "InterCode starts a container and runs a setup step; Penta starts none, so files the task expects are missing.".into()
        },
    })
}

//! Workspace-confined project-wide search and replace (with include/exclude globs,
//! regex/case options, binary file skipping, bounded result caps, and atomic dry-run/apply).

use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum single file size scanned (4 MiB).
pub const MAX_SEARCH_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum matches returned across a single search query.
pub const MAX_SEARCH_MATCHES: usize = 2_000;
/// Maximum directory recursion depth.
pub const MAX_SEARCH_DEPTH: usize = 32;
/// Maximum total files enumerated per search/replace invocation.
pub const MAX_SEARCH_FILES: usize = 50_000;

#[derive(Debug, Error)]
pub enum ProjectSearchError {
    #[error("invalid search query: {0}")]
    InvalidQuery(String),
    #[error("workspace I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSearchOptions {
    pub query: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub max_matches: usize,
}

impl Default for ProjectSearchOptions {
    fn default() -> Self {
        Self {
            query: String::new(),
            is_regex: false,
            case_sensitive: false,
            include_globs: Vec::new(),
            exclude_globs: vec![
                ".git/**".to_string(),
                "target/**".to_string(),
                "node_modules/**".to_string(),
                ".penta/**".to_string(),
            ],
            max_matches: 500,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSearchMatch {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub line_text: String,
    pub matched_text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSearchResult {
    pub files_scanned: usize,
    pub truncated: bool,
    pub matches: Vec<ProjectSearchMatch>,
    /// A workspace's recorded bodies were there and were not searched.
    #[serde(default)]
    pub bodies_left_out: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectReplaceReport {
    pub files_modified: usize,
    pub replacements: usize,
    pub dry_run: bool,
    pub paths: Vec<String>,
}

/// Simple wildcard matcher supporting `*` (non-slash), `**` (any), and `?`.
#[must_use]
pub fn glob_matches(pattern: &str, path: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return true;
    }
    let mut rx = String::from("^");
    let chars: Vec<char> = pat.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    rx.push_str(".*");
                    i += 2;
                    if i < chars.len() && chars[i] == '/' {
                        rx.push_str("(?:/|$)?");
                        i += 1;
                    }
                    continue;
                }
                rx.push_str("[^/]*");
            }
            '?' => rx.push_str("[^/]"),
            other => {
                if "\\.+^$()|[]{}".contains(other) {
                    rx.push('\\');
                }
                rx.push(other);
            }
        }
        i += 1;
    }
    rx.push('$');
    RegexBuilder::new(&rx)
        .case_insensitive(false)
        .size_limit(64 * 1024)
        .build()
        .is_ok_and(|re| re.is_match(path))
}

fn build_matcher(opts: &ProjectSearchOptions) -> Result<regex::Regex, ProjectSearchError> {
    if opts.query.is_empty() {
        return Err(ProjectSearchError::InvalidQuery(
            "Search query cannot be empty.".to_string(),
        ));
    }
    let pattern = if opts.is_regex {
        opts.query.clone()
    } else {
        regex::escape(&opts.query)
    };
    RegexBuilder::new(&pattern)
        .case_insensitive(!opts.case_sensitive)
        .multi_line(true)
        .size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|e| ProjectSearchError::InvalidQuery(e.to_string()))
}

fn should_scan_path(rel: &str, opts: &ProjectSearchOptions) -> bool {
    if opts
        .exclude_globs
        .iter()
        .filter(|g| !g.trim().is_empty())
        .any(|g| glob_matches(g, rel))
    {
        return false;
    }
    let includes: Vec<&String> = opts
        .include_globs
        .iter()
        .filter(|g| !g.trim().is_empty())
        .collect();
    if includes.is_empty() {
        return true;
    }
    includes.iter().any(|g| glob_matches(g, rel))
}

/// Whether `dir`'s folder `name` holds a workspace's recorded bodies. They are evidence, named by
/// what is in them, and may be compressed: text search in History reads them, and nothing may
/// rewrite them.
fn holds_recorded_bodies(dir: &Dir, name: &str) -> bool {
    name == "blobs"
        && ["workspace.sqlite", "workspace.db"]
            .iter()
            .any(|database| dir.is_file(database))
}

/// Adds the files to search to `out_files`; whether recorded bodies were left out.
fn walk_confined(
    dir: &Dir,
    prefix: &str,
    depth: usize,
    opts: &ProjectSearchOptions,
    out_files: &mut Vec<String>,
) -> Result<bool, ProjectSearchError> {
    if depth > MAX_SEARCH_DEPTH || out_files.len() >= MAX_SEARCH_FILES {
        return Ok(false);
    }
    let mut left_out = false;
    for entry in dir.entries()? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if holds_recorded_bodies(dir, &name) {
                left_out = true;
                continue;
            }
            if opts
                .exclude_globs
                .iter()
                .filter(|g| !g.trim().is_empty())
                .any(|g| glob_matches(g, &format!("{rel}/")))
            {
                continue;
            }
            if let Ok(sub) = dir.open_dir(&name) {
                left_out |= walk_confined(&sub, &rel, depth + 1, opts, out_files)?;
            }
        } else if meta.is_file()
            && meta.len() <= MAX_SEARCH_FILE_BYTES
            && should_scan_path(&rel, opts)
        {
            out_files.push(rel);
        }
    }
    Ok(left_out)
}

fn read_utf8_confined(root: &Dir, rel: &str) -> Option<String> {
    let mut file = root.open(rel).ok()?;
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_SEARCH_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_SEARCH_FILE_BYTES || buf.contains(&0) {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Search confined workspace files under `workspace_root` without following symlinks.
pub fn search_project(
    workspace_root: &Path,
    opts: &ProjectSearchOptions,
) -> Result<ProjectSearchResult, ProjectSearchError> {
    let re = build_matcher(opts)?;
    let root = Dir::open_ambient_dir(workspace_root, ambient_authority())?;
    let mut files = Vec::new();
    let bodies_left_out = walk_confined(&root, "", 0, opts, &mut files)?;
    files.sort();

    let cap = opts.max_matches.clamp(1, MAX_SEARCH_MATCHES);
    let mut result = ProjectSearchResult {
        bodies_left_out,
        ..ProjectSearchResult::default()
    };
    for rel in files {
        let Some(text) = read_utf8_confined(&root, &rel) else {
            continue;
        };
        result.files_scanned += 1;
        for (line_idx, line) in text.lines().enumerate() {
            for m in re.find_iter(line) {
                if result.matches.len() >= cap {
                    result.truncated = true;
                    return Ok(result);
                }
                result.matches.push(ProjectSearchMatch {
                    path: rel.clone(),
                    line: line_idx + 1,
                    column: m.start() + 1,
                    line_text: line.chars().take(240).collect(),
                    matched_text: m.as_str().to_string(),
                });
            }
        }
    }
    Ok(result)
}

/// Search and replace across confined workspace files (supports `dry_run` preview).
pub fn replace_in_project(
    workspace_root: &Path,
    opts: &ProjectSearchOptions,
    replacement: &str,
    dry_run: bool,
) -> Result<ProjectReplaceReport, ProjectSearchError> {
    let re = build_matcher(opts)?;
    let root = Dir::open_ambient_dir(workspace_root, ambient_authority())?;
    let mut files = Vec::new();
    walk_confined(&root, "", 0, opts, &mut files)?;
    files.sort();

    let mut report = ProjectReplaceReport {
        files_modified: 0,
        replacements: 0,
        dry_run,
        paths: Vec::new(),
    };
    for rel in files {
        let Some(text) = read_utf8_confined(&root, &rel) else {
            continue;
        };
        let count = re.find_iter(&text).count();
        if count == 0 {
            continue;
        }
        if !dry_run {
            static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
            let meta = root.symlink_metadata(&rel)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let next = if opts.is_regex {
                re.replace_all(&text, replacement)
            } else {
                re.replace_all(&text, regex::NoExpand(replacement))
            };
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!("{rel}.penta-tmp-{}-{seq}", std::process::id());
            let mut open_opts = OpenOptions::new();
            open_opts.write(true).create_new(true);
            // Nobody else may read it before it has the file's own permissions.
            #[cfg(unix)]
            cap_std::fs::OpenOptionsExt::mode(&mut open_opts, 0o600);
            let mut tmp_file = root.open_with(&tmp_name, &open_opts)?;
            let written = tmp_file
                .write_all(next.as_bytes())
                .and_then(|()| tmp_file.set_permissions(meta.permissions()));
            if let Err(err) = written {
                drop(tmp_file);
                let _ = root.remove_file(&tmp_name);
                return Err(ProjectSearchError::Io(err));
            }
            drop(tmp_file);
            if let Err(err) = root.rename(&tmp_name, &root, &rel) {
                let _ = root.remove_file(&tmp_name);
                return Err(ProjectSearchError::Io(err));
            }
        }
        report.files_modified += 1;
        report.replacements += count;
        report.paths.push(rel);
    }
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_replaced_file_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("penta-replace-mode-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir");
        for (name, mode) in [(".env", 0o600), ("run.sh", 0o755)] {
            let file = root.join(name);
            std::fs::write(&file, "old").expect("write");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
        let opts = ProjectSearchOptions {
            query: "old".into(),
            ..ProjectSearchOptions::default()
        };
        replace_in_project(&root, &opts, "new", false).expect("replace");
        for (name, mode) in [(".env", 0o600), ("run.sh", 0o755)] {
            let file = root.join(name);
            assert_eq!(std::fs::read_to_string(&file).expect("read"), "new");
            let now = std::fs::metadata(&file).expect("stat").permissions().mode();
            assert_eq!(now & 0o777, mode, "{name}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn search_and_replace_respects_globs_skips_binary_and_applies_cleanly() {
        let dir =
            std::env::temp_dir().join(format!("penta-project-search-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
        std::fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        std::fs::write(
            dir.join("src/app.rs"),
            "let token = old_api();\nold_api();\n",
        )
        .expect("write app.rs");
        std::fs::write(dir.join("src/bin.dat"), b"\x00\x01old_api\x00").expect("write bin");
        std::fs::write(dir.join(".git/config"), "old_api\n").expect("write git");

        let opts = ProjectSearchOptions {
            query: "old_api".to_string(),
            include_globs: vec!["src/**".to_string()],
            ..ProjectSearchOptions::default()
        };
        let found = search_project(&dir, &opts).expect("search");
        assert_eq!(found.files_scanned, 1);
        assert_eq!(found.matches.len(), 2);
        assert_eq!(found.matches[0].path, "src/app.rs");
        assert_eq!(found.matches[0].line, 1);

        let dry = replace_in_project(&dir, &opts, "new_api", true).expect("dry replace");
        assert_eq!(dry.files_modified, 1);
        assert_eq!(dry.replacements, 2);
        assert!(
            std::fs::read_to_string(dir.join("src/app.rs"))
                .expect("read")
                .contains("old_api")
        );

        let applied = replace_in_project(&dir, &opts, "new_api", false).expect("apply");
        assert_eq!(applied.replacements, 2);
        let updated = std::fs::read_to_string(dir.join("src/app.rs")).expect("read");
        assert_eq!(updated, "let token = new_api();\nnew_api();\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recorded_bodies_are_never_rewritten_and_a_folder_named_like_theirs_is() {
        let root = tempfile::tempdir().unwrap();
        for place in ["app/blobs/ab", "work/blobs/ab"] {
            std::fs::create_dir_all(root.path().join(place)).unwrap();
            std::fs::write(root.path().join(place).join("abc"), "old_api").unwrap();
        }
        std::fs::write(root.path().join("work/workspace.sqlite"), "").unwrap();
        // The folder itself may be the workspace, and the globs are the caller's.
        let opts = ProjectSearchOptions {
            query: "old_api".to_string(),
            exclude_globs: Vec::new(),
            ..ProjectSearchOptions::default()
        };
        let done = replace_in_project(root.path(), &opts, "new_api", false).unwrap();
        assert_eq!(done.paths, ["app/blobs/ab/abc"]);
        let found = search_project(&root.path().join("work"), &opts).unwrap();
        assert!(found.matches.is_empty() && found.bodies_left_out);
        let found = search_project(&root.path().join("app"), &opts).unwrap();
        assert!(!found.bodies_left_out);
        let kept = std::fs::read_to_string(root.path().join("work/blobs/ab/abc")).unwrap();
        assert_eq!(kept, "old_api");
    }
}

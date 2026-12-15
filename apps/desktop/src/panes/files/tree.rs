//! The workspace's files as a tree: the listing (through `penta_policy::WorkspaceRoot`), git's
//! marks over it, and the rows a filter, the hidden-files option and the folded folders leave.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use penta_policy::{EntryKind, WorkspaceRoot};

use crate::panes::notes::validate_workspace_user_rel_path;

/// The deepest folder the listing enters, and the most entries it holds.
const MAX_DEPTH: usize = 6;
pub(super) const MAX_ENTRIES: usize = 2_000;
/// Entries read from one folder: room for the names the listing skips.
const MAX_DIR_ENTRIES: usize = 4 * MAX_ENTRIES;

/// One file or folder of the workspace, by its path from the workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) path: String,
    pub(super) dir: bool,
    pub(super) bytes: u64,
}

/// The workspace's entries, each folder before its contents, folders before files. Symlinks and
/// the workspace's own files are never listed, and `.git` is not entered.
pub(super) fn list(workspace: &Path) -> Result<Vec<Entry>, String> {
    let root = WorkspaceRoot::open(workspace).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    walk(&root, None, 0, &mut out)?;
    Ok(out)
}

fn walk(
    root: &WorkspaceRoot,
    prefix: Option<&str>,
    depth: usize,
    out: &mut Vec<Entry>,
) -> Result<(), String> {
    let mut entries = root
        .read_dir(prefix.map(Path::new), MAX_DIR_ENTRIES)
        .map_err(|e| e.to_string())?;
    entries.sort_by(|a, b| {
        (a.kind == EntryKind::File)
            .cmp(&(b.kind == EntryKind::File))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    for entry in entries {
        if out.len() >= MAX_ENTRIES {
            break;
        }
        let path = match prefix {
            Some(p) => format!("{p}/{}", entry.name),
            None => entry.name,
        };
        if validate_workspace_user_rel_path(&path).is_err() {
            continue;
        }
        match entry.kind {
            EntryKind::Dir => {
                if path.rsplit('/').next() == Some(".git") {
                    continue;
                }
                out.push(Entry {
                    path: path.clone(),
                    dir: true,
                    bytes: 0,
                });
                if depth < MAX_DEPTH {
                    // A folder that cannot be read is left empty, not the whole tree.
                    let _ = walk(root, Some(&path), depth + 1, out);
                }
            }
            EntryKind::File => out.push(Entry {
                path,
                dir: false,
                bytes: entry.len,
            }),
        }
    }
    Ok(())
}

/// What git says about the workspace: marks of changed paths and the ignored ones.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Git {
    changed: BTreeMap<String, char>,
    ignored: Vec<String>,
}

impl Git {
    pub(super) fn from_marks(marks: penta_core::code_review::GitMarks) -> Git {
        Git {
            changed: marks.changed.into_iter().collect(),
            ignored: marks.ignored,
        }
    }

    /// `path` or a folder holding it is ignored.
    pub(super) fn ignores(&self, path: &str) -> bool {
        self.ignored.iter().any(|i| match i.strip_suffix('/') {
            Some(dir) => path == dir || path.starts_with(i.as_str()),
            None => path == i,
        })
    }

    /// The mark of a file, or of a folder with changes inside it.
    pub(super) fn mark(&self, path: &str, dir: bool) -> Option<char> {
        if let Some(&m) = self.changed.get(path) {
            return Some(m);
        }
        if let Some((_, &m)) = self
            .changed
            .iter()
            .find(|(k, _)| k.ends_with('/') && path.starts_with(k.as_str()))
        {
            return Some(m);
        }
        if dir {
            let inside = format!("{path}/");
            let mut under = self
                .changed
                .range(inside.clone()..)
                .take_while(|(k, _)| k.starts_with(&inside));
            return under.next().map(|(_, &m)| if m == '?' { '?' } else { 'M' });
        }
        None
    }
}

/// One shown row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Row {
    pub(super) path: String,
    pub(super) name: String,
    pub(super) depth: usize,
    pub(super) dir: bool,
    pub(super) bytes: u64,
    /// A folder whose contents are shown.
    pub(super) open: bool,
    /// Ignored by git: drawn dimmed.
    pub(super) dimmed: bool,
    pub(super) mark: Option<char>,
}

/// What decides which entries are shown.
pub(super) struct View<'a> {
    /// The folder the panel is rooted at; empty is the workspace root.
    pub(super) root: &'a str,
    pub(super) filter: &'a str,
    pub(super) hidden: bool,
    pub(super) folded: &'a BTreeSet<String>,
    pub(super) git: &'a Git,
}

fn hidden_path(rel: &str) -> bool {
    rel.split('/').any(|s| s.starts_with('.'))
}

/// The rows of `entries` under `view.root`. A filter keeps the files whose name has the words
/// (any case) and the folders on the way to them, every folder open; otherwise a folded folder
/// hides what is in it.
pub(super) fn rows(entries: &[Entry], view: &View) -> Vec<Row> {
    let within = |path: &str| -> Option<String> {
        if view.root.is_empty() {
            Some(path.to_string())
        } else {
            path.strip_prefix(view.root)
                .and_then(|r| r.strip_prefix('/'))
                .map(str::to_string)
        }
    };
    let filter = view.filter.trim().to_lowercase();
    let shown: Vec<(&Entry, String)> = entries
        .iter()
        .filter_map(|e| within(&e.path).map(|rel| (e, rel)))
        .filter(|(_, rel)| view.hidden || !hidden_path(rel))
        .collect();
    // Folders that hold a match.
    let mut keep: BTreeSet<String> = BTreeSet::new();
    if !filter.is_empty() {
        for (e, rel) in &shown {
            let name = rel.rsplit('/').next().unwrap_or(rel);
            if !e.dir && name.to_lowercase().contains(&filter) {
                let mut at = rel.as_str();
                while let Some((parent, _)) = at.rsplit_once('/') {
                    keep.insert(parent.to_string());
                    at = parent;
                }
            }
        }
    }
    let mut out = Vec::new();
    for (e, rel) in shown {
        let name = rel.rsplit('/').next().unwrap_or(&rel).to_string();
        let depth = rel.matches('/').count();
        if filter.is_empty() {
            let hidden_by_fold = view.folded.iter().any(|f| {
                within(f).is_some_and(|f| rel.len() > f.len() && rel.starts_with(&format!("{f}/")))
            });
            if hidden_by_fold {
                continue;
            }
        } else if e.dir {
            if !keep.contains(&rel) {
                continue;
            }
        } else if !name.to_lowercase().contains(&filter) {
            continue;
        }
        out.push(Row {
            open: e.dir && (!filter.is_empty() || !view.folded.contains(&e.path)),
            dimmed: view.git.ignores(&e.path),
            mark: view.git.mark(&e.path, e.dir),
            path: e.path.clone(),
            name,
            depth,
            dir: e.dir,
            bytes: e.bytes,
        });
    }
    out
}

/// The folders the panel can be rooted at: the workspace root and every folder, shallowest
/// first.
pub(super) fn folders(entries: &[Entry]) -> Vec<&str> {
    let mut dirs: Vec<&str> = entries
        .iter()
        .filter(|e| e.dir)
        .map(|e| e.path.as_str())
        .collect();
    dirs.sort_by_key(|d| (d.matches('/').count(), d.to_lowercase()));
    dirs
}

/// The folder a file lives in: its path up to the last slash, empty at the root.
pub(super) fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(p, _)| p)
}

/// The icon-less kind of a file by its name: what the syntax highlighter calls it.
pub(super) fn language(path: &str) -> &'static str {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
    match ext {
        "rs" => "rust",
        "ts" | "tsx" => "typescript",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "py" => "python",
        "go" => "go",
        "json" => "json",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "md" | "markdown" => "markdown",
        "sql" => "sql",
        "sh" | "bash" | "zsh" => "bash",
        "html" | "htm" | "xml" => "html",
        "lua" => "lua",
        _ => "text",
    }
}

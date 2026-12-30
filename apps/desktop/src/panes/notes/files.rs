//! Confined workspace files: path rules and confined read, write, list and delete. Every pane
//! that touches a workspace file goes through these.

use std::path::{Component, Path, PathBuf};

use policy::{EntryKind, FsConfinementError, WorkspaceRoot};

use super::{MAX_WORKSPACE_FILE_BYTES, WorkspaceFileEntry};

// ---- Confined Workspace Filesystem Helpers ------------------------------------------------

pub(super) fn is_reserved_workspace_segment(segment: &str, is_first: bool) -> bool {
    let lower = segment.to_ascii_lowercase();
    if is_first && lower == "blobs" {
        return true;
    }
    lower == "penta.yaml"
        || lower.starts_with(".penta-vault")
        || lower.starts_with(".penta-writer")
        || lower.starts_with(".penta-guests")
        || lower.starts_with(".penta-pace")
        || lower.ends_with(".db")
        || lower.ends_with("-wal")
        || lower.ends_with("-shm")
        || lower.ends_with("-journal")
        || lower.contains(".db-")
        || lower.ends_with(".sqlite")
        || lower.contains(".sqlite-")
}

/// Strictly validate a user-supplied relative path inside the workspace.
/// Blocks traversal, absolute paths, backslashes, drive prefixes, control characters,
/// and reserved internal files (`blobs/`, `penta.yaml`, `.penta-vault*`, `.penta-writer*`, `.penta-guests*`, `.penta-pace*`, `*.db*`, `*.sqlite*`).
pub fn validate_workspace_user_rel_path(rel_path: &str) -> Result<PathBuf, String> {
    if rel_path.is_empty() {
        return Err("Refused empty workspace path.".to_string());
    }
    if rel_path.trim() != rel_path {
        return Err("Refused workspace path with leading or trailing whitespace.".to_string());
    }
    if rel_path.chars().any(|c| c.is_control() || c == '\0') {
        return Err("Refused workspace path containing control or NUL characters.".to_string());
    }
    if rel_path.contains('\\') {
        return Err("Refused workspace path containing backslashes.".to_string());
    }
    if rel_path.starts_with('/') || rel_path.ends_with('/') || rel_path.contains("//") {
        return Err("Refused absolute or non-canonical workspace path.".to_string());
    }

    let raw_segments: Vec<&str> = rel_path.split('/').collect();
    if let Some(first) = raw_segments.first() {
        let bytes = first.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err("Refused drive-prefixed workspace path.".to_string());
        }
    }
    for (idx, seg) in raw_segments.iter().enumerate() {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(format!(
                "Refused non-normal workspace path component '{seg}'."
            ));
        }
        if is_reserved_workspace_segment(seg, idx == 0) {
            return Err(format!(
                "Refused reserved internal workspace path '{rel_path}'."
            ));
        }
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| "Refused non-UTF-8 workspace path.".to_string())?;
                clean.push(s);
            }
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => {
                return Err(format!("Refused non-normal workspace path '{rel_path}'."));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("Refused empty workspace path.".to_string());
    }
    Ok(clean)
}

/// Validate that a file payload fits within the 4 MiB bound.
pub fn validate_workspace_file_size(byte_len: usize) -> Result<(), String> {
    if byte_len > MAX_WORKSPACE_FILE_BYTES {
        return Err(format!(
            "Workspace file payload ({byte_len} bytes) exceeds 4 MiB limit ({MAX_WORKSPACE_FILE_BYTES} bytes)."
        ));
    }
    Ok(())
}

/// Read a confined text file strictly through `policy::WorkspaceRoot` with 4 MiB cap.
/// `None` when the file does not exist; every other failure is an error.
pub fn read_confined_workspace_file(
    workspace_dir: &Path,
    rel_path: &str,
) -> Result<Option<String>, String> {
    let clean = validate_workspace_user_rel_path(rel_path)?;
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    let text = match root.read_to_string(&clean) {
        Ok(text) => text,
        Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e.to_string()),
    };
    validate_workspace_file_size(text.len())?;
    Ok(Some(text))
}

/// Create an empty confined file; refuses a path that already holds a file.
pub fn create_confined_workspace_file(workspace_dir: &Path, rel_path: &str) -> Result<(), String> {
    if read_confined_workspace_file(workspace_dir, rel_path)?.is_some() {
        return Err(format!("'{rel_path}' already exists."));
    }
    write_confined_workspace_file(workspace_dir, rel_path, "")
}

/// Write a confined text file strictly through `policy::WorkspaceRoot` with 4 MiB cap.
pub fn write_confined_workspace_file(
    workspace_dir: &Path,
    rel_path: &str,
    content: &str,
) -> Result<(), String> {
    let clean = validate_workspace_user_rel_path(rel_path)?;
    validate_workspace_file_size(content.len())?;
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    root.write_bytes(&clean, content.as_bytes())
        .map_err(|e| e.to_string())
}

/// The deepest folder the file list walks into, and the most files it lists.
pub(super) const MAX_LIST_DEPTH: usize = 4;
pub(super) const MAX_LISTED_FILES: usize = 500;
/// How many entries of one folder are read: room for the folders and skipped names among them.
pub(super) const MAX_DIR_ENTRIES: usize = 4 * MAX_LISTED_FILES;

/// List non-reserved, non-symlink files inside `workspace_dir`, through
/// `policy::WorkspaceRoot` (symlinks are never listed or entered).
pub fn list_confined_workspace_files(
    workspace_dir: &Path,
) -> Result<Vec<WorkspaceFileEntry>, String> {
    let root = WorkspaceRoot::open(workspace_dir)
        .map_err(|e| format!("Failed to open workspace root: {e}"))?;
    let mut out = Vec::new();
    collect_confined_dir(&root, None, 0, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

pub(super) fn collect_confined_dir(
    root: &WorkspaceRoot,
    prefix: Option<&str>,
    depth: usize,
    out: &mut Vec<WorkspaceFileEntry>,
) -> Result<(), String> {
    let entries = root
        .read_dir(prefix.map(Path::new), MAX_DIR_ENTRIES)
        .map_err(|e| e.to_string())?;
    for entry in entries {
        if out.len() >= MAX_LISTED_FILES {
            break;
        }
        let rel_path = match prefix {
            Some(p) => format!("{p}/{}", entry.name),
            None => entry.name,
        };
        if validate_workspace_user_rel_path(&rel_path).is_err() {
            continue;
        }
        match entry.kind {
            EntryKind::Dir if depth < MAX_LIST_DEPTH => {
                // A folder that cannot be read is left out, not the whole list.
                let _ = collect_confined_dir(root, Some(&rel_path), depth + 1, out);
            }
            EntryKind::Dir => {}
            EntryKind::File => out.push(WorkspaceFileEntry {
                path: rel_path,
                bytes: entry.len,
            }),
        }
    }
    Ok(())
}

/// Delete a single regular, non-symlink user file inside `workspace_dir` through
/// `policy::WorkspaceRoot`. `false` when there is no such file.
pub fn delete_confined_workspace_file(
    workspace_dir: &Path,
    rel_path: &str,
) -> Result<bool, String> {
    let clean_rel = validate_workspace_user_rel_path(rel_path)?;
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    match root.remove_file(&clean_rel) {
        Ok(()) => Ok(true),
        Err(FsConfinementError::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::IsADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e.to_string()),
    }
}

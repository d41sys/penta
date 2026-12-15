//! Reading a workspace file to look at: through `penta_policy::WorkspaceRoot`, never more than
//! [`VIEW_LIMIT`] bytes, and a file that is binary is described, not loaded; a longer one shows
//! its head.

use std::path::Path;

use penta_policy::{EntryKind, FsConfinementError, WorkspaceRoot};

use crate::panes::notes::validate_workspace_user_rel_path;

/// The most a file may hold to be read into the viewer and editor (4 MiB, what the
/// workspace's confined writer accepts).
pub(crate) const VIEW_LIMIT: u64 = crate::panes::notes::MAX_WORKSPACE_FILE_BYTES as u64;
/// How much of a longer file is shown, read-only.
pub(crate) const HEAD_LIMIT: u64 = 64 * 1024;
/// How much of a file is looked at to call it binary.
const SNIFF: usize = 8 * 1024;

/// What a file is, as far as the viewer is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Content {
    Text(String),
    /// Not text: it holds a NUL byte or is not UTF-8.
    Binary {
        bytes: u64,
    },
    /// More than [`VIEW_LIMIT`] bytes: only its first [`HEAD_LIMIT`] bytes are read (`head`,
    /// empty when they are not text).
    Large {
        bytes: Option<u64>,
        head: String,
    },
}

/// The size of `rel` as its folder lists it.
fn len_of(root: &WorkspaceRoot, rel: &Path) -> Option<u64> {
    let name = rel.file_name()?.to_str()?;
    let parent = rel.parent().filter(|p| !p.as_os_str().is_empty());
    root.read_dir(parent, 8_000)
        .ok()?
        .into_iter()
        .find(|e| e.kind == EntryKind::File && e.name == name)
        .map(|e| e.len)
}

/// Reads `rel` under `workspace` to show it. A path outside the workspace (absolute, `..`, a
/// symlink that leaves it), a reserved file and a missing one are errors.
pub(crate) fn read_view(workspace: &Path, rel: &str) -> Result<Content, String> {
    let clean = validate_workspace_user_rel_path(rel)?;
    let root = WorkspaceRoot::open(workspace).map_err(|e| e.to_string())?;
    match root.read_bytes(&clean, VIEW_LIMIT) {
        Ok(bytes) => Ok(classify(bytes)),
        Err(FsConfinementError::TooLarge { .. }) => Ok(Content::Large {
            bytes: len_of(&root, &clean),
            head: head_text(
                root.read_head(&clean, HEAD_LIMIT)
                    .map_err(|e| e.to_string())?,
            ),
        }),
        Err(e) => Err(e.to_string()),
    }
}

/// The text at the start of a long file: the bytes up to the last whole character, nothing when
/// they hold a NUL.
fn head_text(bytes: Vec<u8>) -> String {
    if bytes[..bytes.len().min(SNIFF)].contains(&0) {
        return String::new();
    }
    let valid = match std::str::from_utf8(&bytes) {
        Ok(_) => bytes.len(),
        Err(e) => e.valid_up_to(),
    };
    crate::ui::text::sanitize_display(String::from_utf8_lossy(&bytes[..valid]).into_owned())
}

/// Text (exactly as the file has it) when the bytes are UTF-8 without a NUL near the start.
fn classify(bytes: Vec<u8>) -> Content {
    let len = bytes.len() as u64;
    if bytes[..bytes.len().min(SNIFF)].contains(&0) {
        return Content::Binary { bytes: len };
    }
    match String::from_utf8(bytes) {
        Ok(text) => Content::Text(text),
        Err(_) => Content::Binary { bytes: len },
    }
}

/// A byte count in the words a person reads.
pub(crate) fn size_words(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// The first lines of a text for the preview card.
pub(crate) fn head_lines(text: &str, lines: usize, max_bytes: usize) -> String {
    let mut out = String::new();
    for line in text.lines().take(lines) {
        if out.len() + line.len() > max_bytes {
            let room = max_bytes.saturating_sub(out.len());
            let cut = (0..=room.min(line.len()))
                .rev()
                .find(|i| line.is_char_boundary(*i))
                .unwrap_or(0);
            out.push_str(&line[..cut]);
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

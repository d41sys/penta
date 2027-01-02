//! Files the person asked for that hold, or belong to, something secret.

use std::path::Path;

use policy::{FsConfinementError, WorkspaceRoot};

/// Write `bytes` to `path`, a place the person chose, in a file only its owner may read. It is
/// put in place whole; a link there is replaced, not followed.
///
/// # Errors
/// The folder cannot be opened, or the file not written.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), FsConfinementError> {
    let (folder, name) = place(path)?;
    folder.write_private_atomic(name, bytes)
}

/// The folder of `path`, opened, and the name in it: before something is made that can be
/// written only once.
pub(crate) fn place(path: &Path) -> Result<(WorkspaceRoot, &Path), FsConfinementError> {
    let blocked = || FsConfinementError::EscapeBlocked {
        path: path.display().to_string(),
    };
    let name = path.file_name().ok_or_else(blocked)?;
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok((WorkspaceRoot::open(folder)?, Path::new(name)))
}

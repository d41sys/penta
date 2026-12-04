//! Capability-based workspace filesystem confinement via `cap-std` (anti-symlink & anti-traversal).

use std::io::{self, Read};
use std::path::Path;

use cap_std::ambient_authority;
use cap_std::fs::Dir;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FsConfinementError {
    #[error("path escapes workspace root or is invalid: '{path}'")]
    EscapeBlocked { path: String },
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
}

/// Workspace-anchored filesystem capability that refuses `../` and symlink escapes across OSes.
#[derive(Debug)]
pub struct WorkspaceRoot {
    dir: Dir,
}

impl WorkspaceRoot {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, FsConfinementError> {
        let dir = Dir::open_ambient_dir(root.as_ref(), ambient_authority())?;
        Ok(Self { dir })
    }

    pub fn read_to_string(&self, rel_path: impl AsRef<Path>) -> Result<String, FsConfinementError> {
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        let mut file = self.dir.open(rel).map_err(|e| map_escape(rel, e))?;
        let mut buf = String::new();
        file.read_to_string(&mut buf)?;
        Ok(buf)
    }

    pub fn write_bytes(
        &self,
        rel_path: impl AsRef<Path>,
        data: &[u8],
    ) -> Result<(), FsConfinementError> {
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            self.dir
                .create_dir_all(parent)
                .map_err(|e| map_escape(rel, e))?;
        }
        self.dir.write(rel, data).map_err(|e| map_escape(rel, e))?;
        Ok(())
    }
}

fn validate_relative(path: &Path) -> Result<(), FsConfinementError> {
    if path.is_absolute() {
        return Err(FsConfinementError::EscapeBlocked {
            path: path.display().to_string(),
        });
    }
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(FsConfinementError::EscapeBlocked {
                path: path.display().to_string(),
            });
        }
    }
    Ok(())
}

fn map_escape(rel: &Path, err: io::Error) -> FsConfinementError {
    if err.kind() == io::ErrorKind::PermissionDenied || err.to_string().contains("escape") {
        FsConfinementError::EscapeBlocked {
            path: rel.display().to_string(),
        }
    } else {
        FsConfinementError::Io(err)
    }
}

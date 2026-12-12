//! Capability-based workspace filesystem confinement via `cap-std` (anti-symlink & anti-traversal).

use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

use cap_std::ambient_authority;
use cap_std::fs::Dir;
use thiserror::Error;

/// Maximum byte size permitted when reading a workspace file into memory (16 MiB).
pub const MAX_WORKSPACE_READ_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum FsConfinementError {
    #[error("path escapes workspace root or is invalid: '{path}'")]
    EscapeBlocked { path: String },
    #[error("file '{path}' exceeds maximum read limit of {limit} bytes")]
    TooLarge { path: String, limit: u64 },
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
        self.read_to_string_with_limit(rel_path.as_ref(), MAX_WORKSPACE_READ_BYTES)
    }

    fn read_to_string_with_limit(
        &self,
        rel: &Path,
        max_bytes: u64,
    ) -> Result<String, FsConfinementError> {
        validate_relative(rel)?;
        let file = self.dir.open(rel).map_err(|e| map_escape(rel, e))?;
        let mut limited = file.take(max_bytes.saturating_add(1));
        let mut bytes = Vec::new();
        let mut chunk = [0_u8; 16 * 1024];
        loop {
            let n = limited.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..n]);
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
                return Err(FsConfinementError::TooLarge {
                    path: rel.display().to_string(),
                    limit: max_bytes,
                });
            }
        }
        String::from_utf8(bytes)
            .map_err(|e| FsConfinementError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))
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

    /// Like [`Self::write_bytes`], but readers never see a partly written file: the data goes to
    /// a temporary sibling that is then renamed over `rel_path`.
    pub fn write_bytes_atomic(
        &self,
        rel_path: impl AsRef<Path>,
        data: &[u8],
    ) -> Result<(), FsConfinementError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        let Some(name) = rel.file_name() else {
            return Err(FsConfinementError::EscapeBlocked {
                path: rel.display().to_string(),
            });
        };
        let mut tmp_name = OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(
            ".tmp-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = rel.with_file_name(tmp_name);
        self.write_bytes(&tmp, data)?;
        self.dir.rename(&tmp, &self.dir, rel).map_err(|e| {
            let _ = self.dir.remove_file(&tmp);
            map_escape(rel, e)
        })
    }
}

fn validate_relative(path: &Path) -> Result<(), FsConfinementError> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(FsConfinementError::EscapeBlocked {
            path: path.display().to_string(),
        });
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(FsConfinementError::EscapeBlocked {
                    path: path.display().to_string(),
                });
            }
        }
    }
    if !has_normal {
        return Err(FsConfinementError::EscapeBlocked {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

fn map_escape(rel: &Path, err: io::Error) -> FsConfinementError {
    let msg = err.to_string().to_ascii_lowercase();
    let is_cap_escape = msg.contains("led outside")
        || msg.contains("escape")
        || (err.kind() == io::ErrorKind::PermissionDenied && err.raw_os_error().is_none());
    if is_cap_escape {
        FsConfinementError::EscapeBlocked {
            path: rel.display().to_string(),
        }
    } else {
        FsConfinementError::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("penta-fsroot-{label}-{nanos}-{seq}"))
    }

    #[test]
    fn rejects_empty_dot_root_and_parent_traversal_paths() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = unique_tmp("validate");
        fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;

        for bad in [
            "",
            ".",
            "./notes.md",
            "/",
            "/etc/passwd",
            "../outside.txt",
            "a/../b",
        ] {
            assert!(
                matches!(
                    root.read_to_string(bad),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "expected EscapeBlocked for read '{bad}'"
            );
            assert!(
                matches!(
                    root.write_bytes(bad, b"x"),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "expected EscapeBlocked for write '{bad}'"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn enforces_max_read_size_cap() -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("cap");
        fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;
        root.write_bytes("big.txt", &[b'A'; 128])?;

        assert_eq!(
            root.read_to_string_with_limit(Path::new("big.txt"), 128)?
                .len(),
            128
        );
        assert!(matches!(
            root.read_to_string_with_limit(Path::new("big.txt"), 64),
            Err(FsConfinementError::TooLarge { limit: 64, .. })
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn atomic_write_replaces_the_file_and_leaves_no_temporary()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("atomic");
        fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;
        root.write_bytes_atomic("sub/a.txt", b"one")?;
        root.write_bytes_atomic("sub/a.txt", b"two")?;
        assert_eq!(root.read_to_string("sub/a.txt")?, "two");
        assert_eq!(fs::read_dir(dir.join("sub"))?.count(), 1);
        assert!(matches!(
            root.write_bytes_atomic("../a.txt", b"x"),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_escape_and_distinguishes_real_permission_denied()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = unique_tmp("symlink-perm");
        let outside = unique_tmp("outside");
        fs::create_dir_all(&dir)?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("secret.txt"), b"host-secret")?;
        symlink(outside.join("secret.txt"), dir.join("escape.txt"))?;

        let root = WorkspaceRoot::open(&dir)?;
        assert!(matches!(
            root.read_to_string("escape.txt"),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        assert!(matches!(
            root.write_bytes("escape.txt", b"overwrite"),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        assert_eq!(
            fs::read_to_string(outside.join("secret.txt"))?,
            "host-secret"
        );

        // Real OS PermissionDenied (EACCES) inside workspace should surface as Io, not EscapeBlocked
        let locked = dir.join("locked.txt");
        fs::write(&locked, b"private")?;
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
        let res = root.read_to_string("locked.txt");
        // Restore permissions before assertions so cleanup always succeeds
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o600));
        if let Err(err) = res {
            // Note: running as root can still read mode 000 files; only assert when OS denied it.
            assert!(
                matches!(err, FsConfinementError::Io(ref io_err) if io_err.kind() == io::ErrorKind::PermissionDenied),
                "expected Io(PermissionDenied) for chmod 000 file, got {err:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }
}

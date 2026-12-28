//! Standard per-user directory layout across macOS, Linux, Windows, and headless tests.

use std::path::{Path, PathBuf};

/// Canonical per-user Penta directory locations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppDirs {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub plugins_dir: PathBuf,
}

impl AppDirs {
    /// Derive all standard directories under one explicit base root (e.g., `~/.penta` or a temp dir).
    pub fn from_root(root: impl AsRef<Path>) -> AppDirs {
        let root = root.as_ref().to_path_buf();
        AppDirs {
            config_dir: root.clone(),
            data_dir: root.clone(),
            cache_dir: root.join("cache"),
            logs_dir: root.join("logs"),
            runtime_dir: root.join("run"),
            plugins_dir: root.join("plugins"),
        }
    }

    /// The directories under [`penta_home`].
    pub fn from_env() -> Option<AppDirs> {
        penta_home().map(AppDirs::from_root)
    }
}

/// Penta's own folder: `PENTA_HOME`, else `~/.penta`. The one place that resolves it.
///
/// A test build (the `test-home` feature, which test targets turn on) never takes a person's
/// home: without `PENTA_HOME` it answers a folder of the temporary directory, one per `HOME`,
/// unless `HOME` is itself in that directory.
#[must_use]
pub fn penta_home() -> Option<PathBuf> {
    let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    if let Some(explicit) = set("PENTA_HOME") {
        return Some(PathBuf::from(explicit));
    }
    let home = PathBuf::from(set("HOME").or_else(|| set("USERPROFILE"))?);
    #[cfg(feature = "test-home")]
    if !home.starts_with(std::env::temp_dir()) {
        let name = blake3::hash(home.as_os_str().as_encoded_bytes()).to_hex();
        return Some(own_temp_folder()?.join(&name[..16]));
    }
    Some(home.join(".penta"))
}

/// The folder of the temporary directory that test homes live in, or `None` when it is not
/// this user's alone: on a shared `/tmp` another user can make it first, and would then write
/// what a test build reads as allowed.
#[cfg(feature = "test-home")]
fn own_temp_folder() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
        // This binary was built by the user running it.
        let me = std::fs::metadata(std::env::current_exe().ok()?).ok()?.uid();
        let base = std::env::temp_dir().join(format!("penta-test-home-{me}"));
        let made = std::fs::DirBuilder::new().mode(0o700).create(&base);
        if made.is_err_and(|e| e.kind() != std::io::ErrorKind::AlreadyExists) {
            return None;
        }
        let meta = std::fs::symlink_metadata(&base).ok()?;
        (meta.is_dir() && meta.uid() == me && meta.mode() & 0o077 == 0).then_some(base)
    }
    #[cfg(not(unix))]
    {
        Some(std::env::temp_dir().join("penta-test-home"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_root_builds_expected_subdirectories() {
        let dirs = AppDirs::from_root("/tmp/penta-test");
        assert_eq!(dirs.config_dir, PathBuf::from("/tmp/penta-test"));
        assert_eq!(dirs.runtime_dir, PathBuf::from("/tmp/penta-test/run"));
        assert_eq!(dirs.plugins_dir, PathBuf::from("/tmp/penta-test/plugins"));
        assert_eq!(dirs.logs_dir, PathBuf::from("/tmp/penta-test/logs"));
    }
}

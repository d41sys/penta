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

    /// Resolve per-user directories from environment (`PENTA_HOME` override, else OS home dir).
    pub fn from_env() -> Option<AppDirs> {
        if let Ok(explicit) = std::env::var("PENTA_HOME") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return Some(AppDirs::from_root(PathBuf::from(trimmed)));
            }
        }
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)?;
        Some(AppDirs::from_root(home.join(".penta")))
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

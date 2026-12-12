//! The Terminal's Shell setting: a command line (`/opt/homebrew/bin/fish -l`, `nu`) split into a
//! program and its arguments without any shell evaluation, whose program must be an existing
//! executable. Nothing falls back silently: a setting that names no runnable shell is an error the
//! pane shows. Also the folder a new shell starts in, which falls back to the caller's default.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// A shell the Terminal may start: an absolute executable path and its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellLaunch {
    pub program: PathBuf,
    pub args: Vec<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ShellLaunchError {
    #[error("Shell setting has an unmatched quote: {0}")]
    Unquoted(String),
    #[error("Shell setting contains a control character")]
    ControlCharacter,
    #[error("Shell '{0}': only '~/' is expanded; write the full path")]
    UnsupportedTilde(String),
    #[error("Shell '{0}' is a relative path; write an absolute path or a command name")]
    RelativePath(String),
    #[error("Shell '{0}' was not found on the login PATH")]
    NotFound(String),
    #[error("Shell '{0}' is not an executable file")]
    NotExecutable(String),
}

/// Parse the Shell setting. `Ok(None)` for an empty setting (the login shell runs).
///
/// The program is `~/`-expanded against `home` and must then be absolute, or, as a bare name, is
/// looked up in `search_path` (a `PATH`-style list; relative entries are skipped).
pub fn resolve_shell_launch(
    line: &str,
    home: Option<&Path>,
    search_path: Option<&OsStr>,
) -> Result<Option<ShellLaunch>, ShellLaunchError> {
    if line.chars().any(char::is_control) {
        return Err(ShellLaunchError::ControlCharacter);
    }
    let mut words = shell_words::split(line)
        .map_err(|_| ShellLaunchError::Unquoted(line.trim().to_string()))?
        .into_iter();
    let Some(name) = words.next() else {
        return Ok(None);
    };
    let program = if name.contains('/') || name.starts_with('~') {
        let path = expand_home(&name, home)?;
        if !path.is_absolute() {
            return Err(ShellLaunchError::RelativePath(name));
        }
        if !is_executable_file(&path) {
            return Err(if path.exists() {
                ShellLaunchError::NotExecutable(name)
            } else {
                ShellLaunchError::NotFound(name)
            });
        }
        path
    } else {
        search_path
            .into_iter()
            .flat_map(std::env::split_paths)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(&name))
            .find(|candidate| is_executable_file(candidate))
            .ok_or(ShellLaunchError::NotFound(name))?
    };
    Ok(Some(ShellLaunch {
        program,
        args: words.collect(),
    }))
}

/// The folder a new shell starts in: `requested`, with a leading `~` or `~/` read against `home`,
/// when that is an absolute path to an existing directory. `None` otherwise (empty, relative,
/// `~user`, control characters, missing or not a directory), so the caller keeps its default.
pub fn resolve_start_folder(requested: &str, home: Option<&Path>) -> Option<PathBuf> {
    if requested.chars().any(char::is_control) {
        return None;
    }
    let requested = requested.trim();
    if requested.is_empty() {
        return None;
    }
    let path = expand_home(requested, home).ok()?;
    (path.is_absolute() && path.metadata().is_ok_and(|meta| meta.is_dir())).then_some(path)
}

fn expand_home(name: &str, home: Option<&Path>) -> Result<PathBuf, ShellLaunchError> {
    let Some(rest) = name.strip_prefix('~') else {
        return Ok(PathBuf::from(name));
    };
    let rest = match rest.strip_prefix('/') {
        Some(rest) => rest,
        None if rest.is_empty() => rest,
        None => return Err(ShellLaunchError::UnsupportedTilde(name.to_string())),
    };
    let home = home
        .filter(|h| h.is_absolute())
        .ok_or_else(|| ShellLaunchError::RelativePath(name.to_string()))?;
    Ok(home.join(rest))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn scratch(name: &str) -> std::io::Result<PathBuf> {
        let dir =
            std::env::temp_dir().join(format!("penta-shell-launch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin"))?;
        Ok(dir)
    }

    fn file(path: &Path, mode: u32) -> std::io::Result<()> {
        std::fs::write(path, "#!/bin/sh\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(())
    }

    #[test]
    fn resolves_paths_names_and_arguments_without_evaluating_them() -> TestResult {
        let root = scratch("ok")?;
        let fish = root.join("bin/fish");
        file(&fish, 0o755)?;
        let path = root.join("bin").into_os_string();

        assert_eq!(
            resolve_shell_launch("  ", Some(&root), Some(&path)),
            Ok(None)
        );
        assert_eq!(
            resolve_shell_launch("fish -l -C 'echo $HOME; x'", Some(&root), Some(&path)),
            Ok(Some(ShellLaunch {
                program: fish.clone(),
                args: vec!["-l".into(), "-C".into(), "echo $HOME; x".into()],
            }))
        );
        assert_eq!(
            resolve_shell_launch("~/bin/fish", Some(&root), None),
            Ok(Some(ShellLaunch {
                program: fish.clone(),
                args: vec![],
            }))
        );
        assert_eq!(
            resolve_shell_launch(&format!("'{}'", fish.display()), None, None)
                .map(|s| s.map(|s| s.program)),
            Ok(Some(fish))
        );
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn rejects_shells_that_cannot_run() -> TestResult {
        let root = scratch("bad")?;
        let plain = root.join("bin/plain");
        file(&plain, 0o644)?;
        let path = root.join("bin").into_os_string();
        let err = |line: &str| resolve_shell_launch(line, Some(&root), Some(&path)).err();

        assert_eq!(err("nu"), Some(ShellLaunchError::NotFound("nu".into())));
        assert_eq!(
            err("~/bin/nu"),
            Some(ShellLaunchError::NotFound("~/bin/nu".into()))
        );
        #[cfg(unix)]
        assert_eq!(
            err(&plain.display().to_string()),
            Some(ShellLaunchError::NotExecutable(plain.display().to_string()))
        );
        assert_eq!(
            err(&root.join("bin").display().to_string()),
            Some(ShellLaunchError::NotExecutable(
                root.join("bin").display().to_string()
            ))
        );
        assert_eq!(
            err("bin/fish"),
            Some(ShellLaunchError::RelativePath("bin/fish".into()))
        );
        assert_eq!(
            err("~other/fish"),
            Some(ShellLaunchError::UnsupportedTilde("~other/fish".into()))
        );
        assert_eq!(
            err("fish 'oops"),
            Some(ShellLaunchError::Unquoted("fish 'oops".into()))
        );
        assert_eq!(err("fish\n-c id"), Some(ShellLaunchError::ControlCharacter));
        // A relative PATH entry never resolves a bare name.
        let relative = std::ffi::OsString::from("bin");
        assert!(resolve_shell_launch("plain", Some(&root), Some(&relative)).is_err());
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn start_folder_is_an_existing_absolute_directory_or_nothing() -> TestResult {
        let home = scratch("start-folder")?;
        let projects = home.join("projects");
        std::fs::create_dir(&projects)?;
        std::fs::write(home.join("notes.txt"), "x")?;
        let at = |requested: &str| resolve_start_folder(requested, Some(&home));

        assert_eq!(at(&projects.to_string_lossy()), Some(projects.clone()));
        assert_eq!(at("~"), Some(home.clone()));
        assert_eq!(at(" ~/projects "), Some(projects));
        for refused in [
            "",
            "projects",
            "~/missing",
            "~/notes.txt",
            "~other/projects",
            "~/pro\njects",
            "~/projects\n",
            "\t~/projects",
        ] {
            assert_eq!(at(refused), None, "{refused:?}");
        }
        assert_eq!(resolve_start_folder("~/projects", None), None);
        assert_eq!(
            resolve_start_folder("~/projects", Some(Path::new("relative"))),
            None
        );
        let _ = std::fs::remove_dir_all(home);
        Ok(())
    }
}

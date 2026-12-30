//! Shell integration for zsh and bash: scripts that make the shell report its prompt (OSC 133
//! A/B/C/D, OSC 7 and Penta's OSC 6973 prompt data), injected without touching the user's
//! dotfiles. zsh starts with `ZDOTDIR` on Penta's folder, whose startup files source the user's
//! own; bash starts as `bash --rcfile <Penta's bootstrap>`, which reads the user's startup files
//! as a login (or plain interactive) bash would. Other shells (fish, nu, ...) run without
//! integration.

use std::path::{Path, PathBuf};

use policy::WorkspaceRoot;

use crate::PtyError;

/// Folder under the app root that holds the installed scripts.
const DIR: &str = "shell-integration";
/// The file beside [`DIR`] whose lock makes installs take turns, across processes too.
const LOCK: &str = "shell-integration.lock";

/// Every installed script, relative to [`DIR`]. Feature scripts (`penta-prompt.*`,
/// `penta-complete.zsh`) are sourced by the integration when their `PENTA_NATIVE_*` flag is 1.
const FILES: &[(&str, &str)] = &[
    ("zsh/.zshenv", include_str!("../shell/zsh/.zshenv")),
    ("zsh/.zprofile", include_str!("../shell/zsh/.zprofile")),
    ("zsh/.zshrc", include_str!("../shell/zsh/.zshrc")),
    ("zsh/.zlogin", include_str!("../shell/zsh/.zlogin")),
    (
        "zsh/penta-restore.zsh",
        include_str!("../shell/zsh/penta-restore.zsh"),
    ),
    (
        "zsh/penta-integration.zsh",
        include_str!("../shell/zsh/penta-integration.zsh"),
    ),
    (
        "zsh/penta-prompt.zsh",
        include_str!("../shell/zsh/penta-prompt.zsh"),
    ),
    (
        "zsh/penta-complete.zsh",
        include_str!("../shell/zsh/penta-complete.zsh"),
    ),
    ("bash/penta.bash", include_str!("../shell/bash/penta.bash")),
    (
        "bash/penta-prompt.bash",
        include_str!("../shell/bash/penta-prompt.bash"),
    ),
];

/// Installs the scripts under `<app_root>/shell-integration` and returns that folder, which is
/// then the `ZDOTDIR` of zsh and the home of bash's bootstrap.
///
/// `app_root` is Penta's per-user folder, never a workspace: a shell reads these files and runs
/// them, so nothing a cloned repository could have placed may be among them (zsh also loads a
/// compiled `.zwc` beside a startup file when it is newer). Every install therefore makes the
/// folder what [`FILES`] says and nothing else: folders are `0700`, an entry not in [`FILES`]
/// (a stray file, a `*.zwc`, a link, a folder) is removed, and every file is written again (mode
/// `0600`, replaced atomically so a shell starting meanwhile never reads half a file). A symlink
/// where the folder or one of its subfolders should be is refused, not followed.
pub fn install_shell_integration(app_root: &Path) -> Result<PathBuf, PtyError> {
    let fail =
        |what: &str, e: &dyn std::fmt::Display| PtyError::Integration(format!("{what}: {e}"));
    let dir = app_root.join(DIR);
    if std::fs::symlink_metadata(app_root).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(PtyError::Integration(format!(
            "{} is a link; the shell's hooks are not installed through links",
            app_root.display()
        )));
    }
    std::fs::create_dir_all(app_root).map_err(|e| fail("creating the app folder", &e))?;
    // Two installs at once (two tabs opening, or two Penta processes starting) must not remove
    // each other's temporary files: a lock on a file beside the folder holds the other until
    // this one is done. It is released when `_one_at_a_time` is dropped.
    let lock_path = app_root.join(LOCK);
    if std::fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(PtyError::Integration(format!(
            "{} is a link; the shell's hooks are not installed through links",
            lock_path.display()
        )));
    }
    let mut open = std::fs::OpenOptions::new();
    open.create(true).truncate(false).write(true);
    // A link put there after the check above is refused by the open itself, and the file is
    // the owner's alone.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .mode(0o600);
    }
    let _one_at_a_time = open
        .open(&lock_path)
        .and_then(|f| {
            if f.metadata()?.is_file() {
                Ok(f)
            } else {
                Err(std::io::Error::other("it is not a file"))
            }
        })
        .and_then(|f| f.lock().map(|()| f))
        .map_err(|e| fail("locking the install", &e))?;
    let mut folders: Vec<PathBuf> = vec![dir.clone()];
    folders.extend(
        FILES
            .iter()
            .filter_map(|(rel, _)| Path::new(rel).parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| dir.join(p)),
    );
    folders.dedup();
    for folder in &folders {
        private_folder(folder)?;
    }
    for folder in &folders {
        let wanted: Vec<&std::ffi::OsStr> = FILES
            .iter()
            .map(|(rel, _)| Path::new(rel))
            .filter(|rel| dir.join(rel).parent() == Some(folder))
            .filter_map(Path::file_name)
            .chain(
                folders
                    .iter()
                    .filter(|f| f.parent() == Some(folder))
                    .filter_map(|f| f.file_name()),
            )
            .collect();
        for entry in std::fs::read_dir(folder).map_err(|e| fail("reading the folder", &e))? {
            let entry = entry.map_err(|e| fail("reading the folder", &e))?;
            let path = entry.path();
            let meta =
                std::fs::symlink_metadata(&path).map_err(|e| fail("reading an entry", &e))?;
            let is_wanted_folder = meta.is_dir() && wanted.contains(&entry.file_name().as_os_str());
            let is_wanted_file = meta.is_file() && wanted.contains(&entry.file_name().as_os_str());
            if is_wanted_folder || is_wanted_file {
                continue;
            }
            let removed = if meta.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            removed.map_err(|e| fail("removing a stray entry", &e))?;
        }
    }
    let root = WorkspaceRoot::open(&dir).map_err(|e| fail("opening the folder", &e))?;
    for (rel, content) in FILES {
        root.write_private_atomic(rel, content.as_bytes())
            .map_err(|e| fail("writing a script", &e))?;
    }
    Ok(dir)
}

/// `folder` as a directory only the owner can enter, created if missing. A symlink, or a file,
/// in its place is refused.
fn private_folder(folder: &Path) -> Result<(), PtyError> {
    let fail = |e: std::io::Error| PtyError::Integration(format!("{}: {e}", folder.display()));
    match std::fs::symlink_metadata(folder) {
        Ok(meta) if meta.is_dir() => {}
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(PtyError::Integration(format!(
                "{} is a symbolic link; remove it and start the terminal again",
                folder.display()
            )));
        }
        Ok(_) => std::fs::remove_file(folder).map_err(fail)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(e)),
    }
    if !folder.is_dir() {
        #[cfg_attr(not(unix), expect(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(folder).map_err(fail)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700)).map_err(fail)?;
    }
    Ok(())
}

/// How a shell is started with integration: its arguments and the variables to set.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Injection {
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Rewrite `args` (login flag already added) for `program` so it loads the integration from
/// `dir`; `user_zdotdir` is the `ZDOTDIR` the shell would otherwise get. Shells without
/// integration, zsh told to read no startup files (`-f`, `--no-rcs`: Penta's would never restore
/// `ZDOTDIR`), and bash with arguments the bootstrap cannot honour (`--norc`, `-c`, ...) keep
/// their arguments and get no variables.
pub(crate) fn inject(
    program: &str,
    args: Vec<String>,
    dir: &Path,
    user_zdotdir: Option<String>,
) -> Injection {
    let mut env = Vec::new();
    match program.rsplit('/').next().unwrap_or(program) {
        "zsh" if !args.iter().any(|a| skips_zsh_rcs(a)) => {
            env.push(("ZDOTDIR".into(), dir.join("zsh").display().to_string()));
            if let Some(user) = user_zdotdir {
                env.push(("PENTA_USER_ZDOTDIR".into(), user));
            }
            Injection { args, env }
        }
        "bash"
            if args
                .iter()
                .all(|a| matches!(a.as_str(), "-l" | "--login" | "-i")) =>
        {
            // `--rcfile` applies to a non-login shell only, so the bootstrap reads the login
            // files itself when the shell was to be a login shell.
            env.push(("PENTA_BASH_INJECT".into(), "1".into()));
            if args.iter().any(|a| a == "-l" || a == "--login") {
                env.push(("PENTA_BASH_LOGIN".into(), "1".into()));
            }
            let mut out = vec![
                "--rcfile".to_string(),
                dir.join("bash/penta.bash").display().to_string(),
            ];
            out.extend(args.into_iter().filter(|a| a == "-i"));
            Injection { args: out, env }
        }
        _ => Injection { args, env },
    }
}

/// zsh's `-f` (`--no-rcs`), alone or among other single-letter options (`-if`).
fn skips_zsh_rcs(arg: &str) -> bool {
    matches!(arg, "--no-rcs" | "--norcs" | "--no_rcs")
        || (arg.len() > 1
            && arg.starts_with('-')
            && !arg.starts_with("--")
            && arg[1..].chars().all(|c| c.is_ascii_alphabetic())
            && arg.contains('f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An install waits while another holder (another process, as far as the lock can tell)
    /// has the lock, and goes on once it lets go.
    #[test]
    fn an_install_waits_for_the_one_holding_the_lock() -> Result<(), Box<dyn std::error::Error>> {
        let scratch = std::env::temp_dir().join(format!("penta-pty-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        let root = scratch.join("app");
        std::fs::create_dir_all(&root)?;
        let held = std::fs::File::create(root.join(LOCK))?;
        held.lock()?;
        let (done_tx, done) = std::sync::mpsc::channel();
        std::thread::scope(|s| -> Result<(), Box<dyn std::error::Error>> {
            s.spawn(|| {
                let _ = done_tx.send(install_shell_integration(&root).is_ok());
            });
            let waited = done
                .recv_timeout(std::time::Duration::from_millis(300))
                .is_err();
            held.unlock()?;
            assert!(waited, "the install did not wait for the lock");
            assert!(done.recv_timeout(std::time::Duration::from_secs(10))?);
            Ok(())
        })?;
        std::fs::remove_dir_all(&scratch)?;
        Ok(())
    }

    /// Installs that overlap, each through its own handle on the lock, all succeed and leave
    /// every script in place.
    #[test]
    fn installs_at_the_same_time_take_turns() -> Result<(), Box<dyn std::error::Error>> {
        let scratch = std::env::temp_dir().join(format!("penta-pty-turns-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        let root = scratch.join("app");
        let results: Vec<Result<PathBuf, PtyError>> = std::thread::scope(|s| {
            let runs: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        (0..3)
                            .map(|_| install_shell_integration(&root))
                            .collect::<Result<Vec<_>, _>>()
                            .map(|mut dirs| dirs.remove(0))
                    })
                })
                .collect();
            runs.into_iter()
                .map(|r| {
                    r.join()
                        .unwrap_or_else(|_| Err(PtyError::Integration("panic".into())))
                })
                .collect()
        });
        for r in results {
            r?;
        }
        for (rel, content) in FILES {
            assert_eq!(std::fs::read_to_string(root.join(DIR).join(rel))?, *content);
        }
        std::fs::remove_dir_all(&scratch)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_install_leaves_only_the_scripts_private_and_refuses_links()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let scratch =
            std::env::temp_dir().join(format!("penta-pty-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch)?;
        let root = scratch.join("app");
        let dir = install_shell_integration(&root)?;
        // What a cloned repository (or anything else) could leave beside the scripts.
        std::fs::write(dir.join("zsh/.zshenv.zwc"), b"compiled")?;
        std::fs::write(dir.join("zsh/penta-integration.zsh.zwc"), b"compiled")?;
        std::fs::write(dir.join("stray.sh"), b"evil")?;
        std::fs::create_dir_all(dir.join("bash/extra"))?;
        std::fs::write(dir.join("bash/extra/x"), b"evil")?;
        symlink("/etc/passwd", dir.join("zsh/.zlogout"))?;
        std::fs::write(dir.join("zsh/.zshenv"), b"tampered")?;
        std::fs::set_permissions(dir.join("zsh"), std::fs::Permissions::from_mode(0o777))?;

        install_shell_integration(&root)?;
        let mut found: Vec<String> = Vec::new();
        for folder in [dir.clone(), dir.join("zsh"), dir.join("bash")] {
            for entry in std::fs::read_dir(&folder)? {
                found.push(entry?.path().strip_prefix(&dir)?.display().to_string());
            }
        }
        found.sort();
        let mut want: Vec<String> = FILES.iter().map(|(rel, _)| (*rel).to_string()).collect();
        want.extend(["zsh".to_string(), "bash".to_string()]);
        want.sort();
        assert_eq!(found, want);
        for (rel, content) in FILES {
            let path = dir.join(rel);
            assert_eq!(
                std::fs::read_to_string(&path)?,
                *content,
                "{rel} was not rewritten"
            );
            assert_eq!(
                std::fs::metadata(&path)?.permissions().mode() & 0o777,
                0o600,
                "{rel}"
            );
        }
        for folder in [dir.clone(), dir.join("zsh"), dir.join("bash")] {
            assert_eq!(
                std::fs::metadata(&folder)?.permissions().mode() & 0o777,
                0o700
            );
        }

        // A link where a folder belongs is refused, and nothing is written through it.
        let outside = scratch.join("outside");
        std::fs::create_dir_all(&outside)?;
        std::fs::remove_dir_all(dir.join("zsh"))?;
        symlink(&outside, dir.join("zsh"))?;
        assert!(install_shell_integration(&root).is_err());
        assert_eq!(std::fs::read_dir(&outside)?.count(), 0);

        // The same for the app folder itself.
        let linked = scratch.join("linked-root");
        symlink(&outside, &linked)?;
        assert!(install_shell_integration(&linked).is_err());
        assert_eq!(std::fs::read_dir(&outside)?.count(), 0);
        std::fs::remove_dir_all(&scratch)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_install_takes_the_scripts_of_unsupported_shells_away()
    -> Result<(), Box<dyn std::error::Error>> {
        let scratch = std::env::temp_dir().join(format!("penta-pty-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        let root = scratch.join("app");
        let old = ["fish/penta.fish", "nu/penta.nu", "pwsh/penta.ps1"];
        for rel in old {
            let path = root.join(DIR).join(rel);
            std::fs::create_dir_all(path.parent().ok_or("no parent")?)?;
            std::fs::write(path, "from an earlier version")?;
        }
        let dir = install_shell_integration(&root)?;
        let mut left: Vec<String> = std::fs::read_dir(&dir)?
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?;
        left.sort();
        assert_eq!(left, ["bash", "zsh"]);
        std::fs::remove_dir_all(&scratch)?;
        Ok(())
    }

    #[test]
    fn bash_with_arguments_the_bootstrap_cannot_honour_runs_without_integration() {
        let dir = Path::new("/app/shell-integration");
        let plain = inject("/bin/bash", vec!["--norc".into()], dir, None);
        assert_eq!(plain.args, ["--norc"]);
        assert!(plain.env.is_empty());

        let login = inject("/bin/bash", vec!["-l".into()], dir, None);
        assert_eq!(
            login.args,
            ["--rcfile", "/app/shell-integration/bash/penta.bash"]
        );
        assert!(login.env.contains(&("PENTA_BASH_LOGIN".into(), "1".into())));
    }

    #[test]
    fn zsh_that_reads_no_startup_files_keeps_its_zdotdir() {
        let dir = Path::new("/app/shell-integration");
        for args in [["-l", "-f"], ["-l", "-if"], ["-l", "--no-rcs"]] {
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            let plain = inject("/bin/zsh", args.clone(), dir, None);
            assert_eq!(plain, Injection { args, env: vec![] });
        }
        assert!(
            !inject("/bin/zsh", vec!["-l".into()], dir, None)
                .env
                .is_empty()
        );
    }
}

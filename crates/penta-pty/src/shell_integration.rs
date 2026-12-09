//! Shell integration for zsh and bash: scripts that make the shell report its prompt (OSC 133
//! A/B/C/D, OSC 7 and Penta's OSC 6973 prompt data), injected without touching the user's
//! dotfiles. zsh starts with `ZDOTDIR` on Penta's folder, whose startup files source the user's
//! own; bash starts as `bash --rcfile <Penta's bootstrap>`, which reads the user's startup files
//! as a login (or plain interactive) bash would. Other shells (fish, nu, ...) run without
//! integration.

use std::path::{Path, PathBuf};

use penta_policy::WorkspaceRoot;

use crate::PtyError;

/// Folder under the app root that holds the installed scripts.
const DIR: &str = "shell-integration";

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

/// Write the scripts under `<app_root>/shell-integration` (only files whose content changed, each
/// replaced atomically, so a shell starting meanwhile never reads a half-written file) and
/// return that folder.
///
/// Writes go through [`WorkspaceRoot`], which confines them to `app_root` and refuses symlink
/// escapes, so a planted link under the app folder cannot redirect them.
pub fn install_shell_integration(app_root: &Path) -> Result<PathBuf, PtyError> {
    let root = WorkspaceRoot::open(app_root).map_err(|e| PtyError::Integration(e.to_string()))?;
    for (rel, content) in FILES {
        let rel = Path::new(DIR).join(rel);
        if root.read_to_string(&rel).ok().as_deref() != Some(*content) {
            root.write_bytes_atomic(&rel, content.as_bytes())
                .map_err(|e| PtyError::Integration(e.to_string()))?;
        }
    }
    Ok(app_root.join(DIR))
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

//! Cross-OS PTY terminal session bridge powered by `portable-pty` (Unix PTY + Windows ConPTY).

pub mod shell_integration;
pub mod transcript;
mod utf8;

pub use penta_policy::{ShellLaunch, ShellLaunchError};
pub use shell_integration::install_shell_integration;

pub use utf8::Utf8Stream;

pub use transcript::{
    BoundedTranscriptLog, MAX_ESCAPE_SEQ_BYTES, MAX_SINGLE_ENTRY_BYTES, MAX_TRANSCRIPT_ENTRIES,
    MAX_TRANSCRIPT_TOTAL_BYTES, MIN_TRANSCRIPT_TOTAL_BYTES, SanitizeMode, SanitizeStats,
    TerminalStreamSanitizer, TranscriptDirection, TranscriptEntry, TranscriptLogStats,
    redact_terminal_secrets, sanitize_terminal_text,
};

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use penta_core::{Actor, EventBus, EventKind};
use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde_json::json;
use thiserror::Error;
use tokio::sync::mpsc;

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("failed to open PTY: {0}")]
    Open(String),
    #[error("failed to spawn shell: {0}")]
    Spawn(String),
    #[error("invalid PTY dimensions: cols={cols}, rows={rows}")]
    InvalidSize { cols: u16, rows: u16 },
    #[error("unsafe command rejected for review paste: {0}")]
    UnsafeCommand(String),
    #[error("{0}")]
    Shell(#[from] ShellLaunchError),
    #[error("could not install shell integration: {0}")]
    Integration(String),
    #[error("PTY I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validate a command before pasting into a live PTY for human review (never auto-executed).
/// Strips trailing `\r`/`\n` and fails closed if any embedded newline, Unicode line separator,
/// or control character (other than horizontal tab) remains.
pub fn validate_command_for_review(command: &str) -> Result<&str, PtyError> {
    let trimmed = command.trim_end_matches(['\r', '\n']);
    if trimmed.chars().any(|c| {
        matches!(c, '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}')
            || (c.is_control() && c != '\t')
    }) {
        return Err(PtyError::UnsafeCommand(
            "embedded newline or control character forbidden in paste_command_for_review"
                .to_string(),
        ));
    }
    Ok(trimmed)
}

/// Configuration for spawning a workspace-scoped terminal session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyConfig {
    pub working_dir: PathBuf,
    pub proxy_url: Option<String>,
    pub ca_cert_path: Option<PathBuf>,
    pub cols: u16,
    pub rows: u16,
    /// The Shell setting, resolved ([`resolve_shell_setting`]); `None` runs the login shell.
    pub shell: Option<ShellLaunch>,
    /// Installed integration scripts ([`install_shell_integration`]); `None` starts the shell
    /// without integration.
    pub integration_dir: Option<PathBuf>,
    /// Penta draws the prompt (`PENTA_NATIVE_PROMPT=1`).
    pub native_prompt: bool,
    /// Penta shows Tab completions (`PENTA_NATIVE_COMPLETION=1`).
    pub native_completion: bool,
    /// Per-session secret the completion script echoes in its payloads
    /// (`PENTA_COMPLETE_TOKEN`, set only with native completion), so output that merely looks
    /// like a completion payload is not taken for one.
    pub completion_token: Option<String>,
    /// Native prompt options (`PENTA_PROMPT_BLANK_LINE=1`, `PENTA_PROMPT_COLLAPSE=1`).
    pub prompt_blank_line: bool,
    pub prompt_collapse: bool,
}

impl PtyConfig {
    #[must_use]
    pub fn for_workspace(working_dir: PathBuf, proxy_url: Option<String>) -> Self {
        Self {
            working_dir,
            proxy_url,
            ca_cert_path: None,
            cols: 120,
            rows: 36,
            shell: None,
            integration_dir: None,
            native_prompt: false,
            native_completion: false,
            completion_token: None,
            prompt_blank_line: false,
            prompt_collapse: false,
        }
    }

    /// Environment variables injected into every workspace shell so manual runs inherit
    /// Penta's recording proxy automatically.
    #[must_use]
    pub fn injected_env(&self) -> Vec<(String, String)> {
        let mut env = vec![
            ("TERM".to_string(), "xterm-256color".to_string()),
            ("COLORTERM".to_string(), "truecolor".to_string()),
            ("TERM_PROGRAM".to_string(), "Penta".to_string()),
            (
                "TERM_PROGRAM_VERSION".to_string(),
                env!("CARGO_PKG_VERSION").to_string(),
            ),
        ];
        for (on, key) in [
            (self.native_prompt, "PENTA_NATIVE_PROMPT"),
            (self.native_completion, "PENTA_NATIVE_COMPLETION"),
            (self.prompt_blank_line, "PENTA_PROMPT_BLANK_LINE"),
            (self.prompt_collapse, "PENTA_PROMPT_COLLAPSE"),
        ] {
            if on {
                env.push((key.to_string(), "1".to_string()));
            }
        }
        if self.native_completion
            && let Some(token) = &self.completion_token
        {
            env.push(("PENTA_COMPLETE_TOKEN".to_string(), token.clone()));
        }
        if let Some(proxy) = &self.proxy_url {
            env.push(("HTTP_PROXY".to_string(), proxy.clone()));
            env.push(("HTTPS_PROXY".to_string(), proxy.clone()));
            env.push(("http_proxy".to_string(), proxy.clone()));
            env.push(("https_proxy".to_string(), proxy.clone()));
        }
        if let Some(ca) = &self.ca_cert_path {
            let ca_str = ca.display().to_string();
            env.push(("SSL_CERT_FILE".to_string(), ca_str.clone()));
            env.push(("NODE_EXTRA_CA_CERTS".to_string(), ca_str));
        }
        env
    }
}

/// Live cross-OS PTY terminal handle connected to `EventBus`.
/// Terminates the spawned child shell cleanly on `Drop` so closing a terminal never leaks orphans.
pub struct PtySession {
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    killer: Mutex<Option<Box<dyn ChildKiller + Send + Sync>>>,
    child_pid: Option<u32>,
    bus: EventBus,
}

impl std::fmt::Debug for PtySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtySession")
            .field("child_pid", &self.child_pid)
            .finish_non_exhaustive()
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        let mut guard = self
            .killer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut killer) = guard.take() {
            let _ = killer.kill();
        }
    }
}

impl PtySession {
    /// Return the OS process ID of the spawned shell child process, if available.
    #[must_use]
    pub const fn child_pid(&self) -> Option<u32> {
        self.child_pid
    }

    /// Whether the shell itself holds the terminal's foreground, i.e. no job runs in it (the shell
    /// is a session leader, so its pid is its process group). `None` where the OS cannot say.
    #[must_use]
    pub fn shell_in_foreground(&self) -> Option<bool> {
        #[cfg(unix)]
        {
            let shell = i32::try_from(self.child_pid?).ok()?;
            let leader = self
                .master
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .process_group_leader()?;
            Some(leader == shell)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// The command name of the job holding the terminal's foreground (`vim`, `cargo`), or `None`
    /// while the shell itself does or where the OS cannot say.
    #[must_use]
    pub fn foreground_process(&self) -> Option<String> {
        #[cfg(unix)]
        {
            let shell = i32::try_from(self.child_pid?).ok()?;
            let leader = self
                .master
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .process_group_leader()?;
            if leader == shell {
                return None;
            }
            let pid = sysinfo::Pid::from_u32(u32::try_from(leader).ok()?);
            let mut system = sysinfo::System::new();
            system.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::Some(&[pid]),
                false,
                sysinfo::ProcessRefreshKind::nothing(),
            );
            let name = system.process(pid)?.name().to_string_lossy().into_owned();
            (!name.is_empty()).then_some(name)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Spawn a real interactive shell inside `config.working_dir` and return the session + output stream.
    pub fn spawn(
        config: &PtyConfig,
        bus: EventBus,
    ) -> Result<(Self, mpsc::Receiver<Vec<u8>>), PtyError> {
        let (cmd, shell, args) = shell_command(config);
        Self::spawn_command(config, bus, cmd, shell, args)
    }

    fn spawn_command(
        config: &PtyConfig,
        bus: EventBus,
        cmd: CommandBuilder,
        shell: String,
        args: Vec<String>,
    ) -> Result<(Self, mpsc::Receiver<Vec<u8>>), PtyError> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: config.rows.max(1),
                cols: config.cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Open(e.to_string()))?;

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Spawn(e.to_string()))?;
        let child_pid = child.process_id();
        let killer = child.clone_killer();
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::Open(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| PtyError::Open(e.to_string()))?;

        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        let bus_for_exit = bus.clone();
        bus.publish_with_payload(
            Actor::Operator,
            EventKind::TerminalCommandStarted,
            format!("Started workspace shell ({shell})"),
            json!({ "shell": shell, "args": args, "cwd": config.working_dir.display().to_string() }),
        );

        std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
            let exit_code = child.wait().map(|s| s.exit_code()).unwrap_or(0);
            bus_for_exit.publish_with_payload(
                Actor::Operator,
                EventKind::TerminalCommandFinished,
                format!("Workspace shell exited with code {exit_code}"),
                json!({ "exit_code": exit_code }),
            );
        });

        Ok((
            Self {
                master: Arc::new(Mutex::new(pair.master)),
                writer: Arc::new(Mutex::new(writer)),
                killer: Mutex::new(Some(killer)),
                child_pid,
                bus,
            },
            rx,
        ))
    }

    /// Write raw bytes (e.g., keystrokes from `xterm.js`) to the terminal.
    pub fn write_input(&self, data: &[u8]) -> Result<(), PtyError> {
        let mut w = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    /// Paste a Mentor Lens suggested command into the terminal **without** pressing Enter,
    /// so beginners can inspect every flag and execute it manually.
    /// Rejects any embedded newline (`\r`/`\n`) or control character to prevent auto-execution.
    pub fn paste_command_for_review(&self, command: &str) -> Result<(), PtyError> {
        let safe_cmd = validate_command_for_review(command)?;
        self.write_input(safe_cmd.as_bytes())?;
        self.bus.publish_with_payload(
            Actor::Agent,
            EventKind::MentorExplanationReady,
            format!("Pasted command for review: {safe_cmd}"),
            json!({ "command": safe_cmd, "auto_executed": false }),
        );
        Ok(())
    }

    /// Resize the PTY grid when the user drags a split pane. Rejects zero-width or zero-height sizes.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        if cols == 0 || rows == 0 {
            return Err(PtyError::InvalidSize { cols, rows });
        }
        let master = self
            .master
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Open(e.to_string()))
    }
}

/// The command that starts the session's shell: the Shell setting or the login shell, as a
/// login shell, with the integration injected and Penta's environment. Returns it with the
/// shell's path and arguments.
fn shell_command(config: &PtyConfig) -> (CommandBuilder, String, Vec<String>) {
    let (shell, user_args) = config.shell.as_ref().map_or_else(
        || (default_shell(), Vec::new()),
        |launch| (launch.program.display().to_string(), launch.args.clone()),
    );
    // A login shell reads /etc/zprofile and ~/.zprofile (PATH via path_helper), as
    // Terminal.app does; apps opened from Finder start with a minimal environment.
    let mut args = Vec::new();
    if let Some(flag) = login_flag(&shell)
        && !user_args.iter().any(|a| is_login_arg(a))
    {
        args.push(flag.to_string());
    }
    args.extend(user_args);
    let injection = match &config.integration_dir {
        Some(dir) => shell_integration::inject(&shell, args, dir, std::env::var("ZDOTDIR").ok()),
        None => shell_integration::Injection {
            args,
            env: Vec::new(),
        },
    };
    let mut cmd = CommandBuilder::new(&shell);
    cmd.args(&injection.args);
    cmd.cwd(&config.working_dir);
    for (key, _) in std::env::vars_os() {
        if let Some(key) = key.to_str()
            && is_foreign_terminal_env(key)
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("SHELL", &shell);
    if ["LANG", "LC_ALL", "LC_CTYPE"]
        .iter()
        .all(|k| std::env::var_os(k).is_none())
    {
        cmd.env("LANG", "en_US.UTF-8");
    }
    for (k, v) in config.injected_env().into_iter().chain(injection.env) {
        cmd.env(k, v);
    }
    (cmd, shell, injection.args)
}

/// Resolve the Shell setting (`/opt/homebrew/bin/fish -l`, `nu`): `None` when empty (the login
/// shell runs), else the executable it names, `~/`-expanded or looked up on the login `PATH`.
pub fn resolve_shell_setting(line: &str) -> Result<Option<ShellLaunch>, PtyError> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    Ok(penta_policy::resolve_shell_launch(
        line,
        home.as_deref(),
        login_path(),
    )?)
}

/// The `PATH` the account's login shell sets up (Homebrew, `~/.cargo/bin`, ... live there, not in
/// the minimal environment of an app opened from Finder), asked once and kept; Penta's own `PATH`
/// where the login shell cannot say. Returns `None` only when neither is known. Other launchers
/// (ACP agents) use it to look up bare program names the way the Terminal does.
pub fn login_path() -> Option<&'static OsStr> {
    static LOGIN_PATH: LazyLock<Option<OsString>> = LazyLock::new(|| {
        ask_login_path(&default_shell(), None, std::time::Duration::from_secs(5))
            .or_else(|| std::env::var_os("PATH"))
    });
    LOGIN_PATH.as_deref()
}

/// Run `shell` as a login shell printing its `PATH`, giving up after `timeout`. `home` replaces
/// `HOME` (and drops `ZDOTDIR`) so the shell reads another set of startup files.
///
/// A job the startup files leave in the background may hold the output pipe open long after the
/// shell exits, so the output is collected on a detached thread and read only until the shell has
/// exited and its output has gone quiet.
#[cfg(unix)]
fn ask_login_path(
    shell: &str,
    home: Option<&Path>,
    timeout: std::time::Duration,
) -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;
    use std::process::{Command, Stdio};
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::time::{Duration, Instant};
    const START: &[u8] = b"__PENTA_LOGIN_PATH__";
    const END: &[u8] = b"__PENTA_LOGIN_PATH_END__";
    const POLL: Duration = Duration::from_millis(20);
    const QUIET: Duration = Duration::from_millis(200);

    let flag = login_flag(shell)?;
    let mut command = Command::new(shell);
    command
        .args([
            flag,
            "-c",
            "printf '__PENTA_LOGIN_PATH__%s__PENTA_LOGIN_PATH_END__' \"$PATH\"",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(home) = home {
        command.env("HOME", home).env_remove("ZDOTDIR");
    }
    let cwd = home.map_or_else(
        || std::env::var_os("HOME").map_or_else(std::env::temp_dir, PathBuf::from),
        Path::to_path_buf,
    );
    let mut child = command.current_dir(cwd).spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0_u8; 4096];
        while let Ok(n @ 1..) = stdout.read(&mut buf) {
            if tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut exited = false;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left.min(if exited { QUIET } else { POLL })) {
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) if exited => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        exited = exited || matches!(child.try_wait(), Ok(Some(_)));
    }
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
    }
    let start = out.windows(START.len()).rposition(|w| w == START)? + START.len();
    let len = out[start..].windows(END.len()).position(|w| w == END)?;
    (len > 0).then(|| OsString::from_vec(out[start..start + len].to_vec()))
}

#[cfg(not(unix))]
fn ask_login_path(
    _shell: &str,
    _home: Option<&Path>,
    _timeout: std::time::Duration,
) -> Option<OsString> {
    None
}

fn default_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string())
    }
    #[cfg(not(windows))]
    {
        let account_shell = nix::unistd::User::from_uid(nix::unistd::Uid::current())
            .ok()
            .flatten()
            .map(|user| user.shell);
        resolve_shell(std::env::var_os("SHELL"), account_shell)
    }
}

/// `$SHELL` when it is an absolute path, else the account's login shell (macOS does not set
/// `$SHELL` for apps opened from Finder or the Dock), else `/bin/sh`.
#[cfg(not(windows))]
fn resolve_shell(env_shell: Option<std::ffi::OsString>, account_shell: Option<PathBuf>) -> String {
    env_shell
        .map(PathBuf::from)
        .into_iter()
        .chain(account_shell)
        .find(|p| p.is_absolute())
        .map_or_else(|| "/bin/sh".to_string(), |p| p.display().to_string())
}

/// Variables naming the terminal Penta was started from (Tern, iTerm, kitty, tmux, an omp agent
/// shell, ...) or that shell's state. Passed on, they make programs in Penta's Terminal address
/// that other terminal: omp would speak Tern's UI protocol. The login shell re-sets anything the
/// user's dotfiles define. Penta's own `PENTA_*` flags, inherited when Penta itself was started
/// from a Penta terminal, would override this session's settings.
fn is_foreign_terminal_env(key: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "PENTA_",
        "TERN_",
        "OMP_",
        "ITERM_",
        "KITTY_",
        "WEZTERM_",
        "VSCODE_",
        "ALACRITTY_",
        "GHOSTTY_",
        "WARP_",
        "KONSOLE_",
        "VTE_",
        "TMUX_",
    ];
    matches!(
        key,
        "TERM_PROGRAM"
            | "TERM_PROGRAM_VERSION"
            | "TERM_SESSION_ID"
            | "TERMINFO"
            | "TERMINFO_DIRS"
            | "LC_TERMINAL"
            | "LC_TERMINAL_VERSION"
            | "COLORTERM"
            | "OMPCODE"
            | "TMUX"
            | "STY"
            | "WINDOWID"
            | "PWD"
            | "OLDPWD"
            | "SHLVL"
            | "_"
    ) || PREFIXES.iter().any(|prefix| key.starts_with(prefix))
}

/// The flag that starts `shell` as a login shell, for shells that take one.
fn login_flag(shell: &str) -> Option<&'static str> {
    let name = Path::new(shell)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(shell);
    match name {
        "zsh" | "bash" | "sh" | "dash" | "ksh" | "mksh" | "fish" | "tcsh" | "csh" | "nu"
        | "xonsh" => Some("-l"),
        "pwsh" | "pwsh-preview" => Some("-Login"),
        _ => None,
    }
}

fn is_login_arg(arg: &str) -> bool {
    matches!(arg, "-l" | "--login" | "-Login" | "-login")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_injects_proxy_and_ca_env_when_configured() {
        let mut cfg = PtyConfig::for_workspace(
            PathBuf::from("/tmp/lab"),
            Some("http://127.0.0.1:8788".to_string()),
        );
        cfg.ca_cert_path = Some(PathBuf::from("/tmp/lab/ca.pem"));
        let env = cfg.injected_env();
        assert!(
            env.iter()
                .any(|(k, v)| k == "HTTP_PROXY" && v == "http://127.0.0.1:8788")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "SSL_CERT_FILE" && v == "/tmp/lab/ca.pem")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "TERM" && v == "xterm-256color")
        );
    }

    fn strip_ansi(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                match chars.peek() {
                    Some('[') => {
                        chars.next();
                        for next in chars.by_ref() {
                            if ('@'..='~').contains(&next) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        while let Some(next) = chars.next() {
                            if next == '\x07' || (next == '\x1b' && chars.peek() == Some(&'\\')) {
                                if next == '\x1b' {
                                    chars.next();
                                }
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn drops_the_launching_terminals_identity_but_keeps_user_env() {
        for foreign in [
            "TERM_PROGRAM",
            "TERN_PANE_SOCKET",
            "OMPCODE",
            "ITERM_SESSION_ID",
            "TERMINFO",
            "PWD",
            "PENTA_NATIVE_PROMPT",
            "PENTA_USER_ZDOTDIR",
        ] {
            assert!(is_foreign_terminal_env(foreign), "{foreign}");
        }
        for kept in [
            "PATH",
            "HOME",
            "LANG",
            "SSH_AUTH_SOCK",
            "TERMINAL_THEME",
            "OMPX",
        ] {
            assert!(!is_foreign_terminal_env(kept), "{kept}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn shell_falls_back_to_the_account_shell_without_shell_env() {
        let zsh = Some(PathBuf::from("/bin/zsh"));
        assert_eq!(resolve_shell(None, zsh.clone()), "/bin/zsh");
        assert_eq!(resolve_shell(Some("".into()), zsh.clone()), "/bin/zsh");
        assert_eq!(
            resolve_shell(Some("/opt/homebrew/bin/fish".into()), zsh),
            "/opt/homebrew/bin/fish"
        );
        assert_eq!(resolve_shell(None, None), "/bin/sh");
        assert!(login_flag("/bin/zsh").is_some() && login_flag("/usr/bin/elvish").is_none());
    }

    #[tokio::test]
    async fn pty_spawns_shell_and_echoes_output() -> Result<(), Box<dyn std::error::Error>> {
        let bus = EventBus::new();
        let cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        let (session, mut rx) = PtySession::spawn(&cfg, bus)?;

        #[cfg(not(windows))]
        let mut command_sent = {
            session.write_input(b"echo PENTA_PTY_OK\nexit\n")?;
            true
        };
        #[cfg(windows)]
        let mut command_sent = false;

        let mut captured = String::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
                Ok(Some(chunk)) => {
                    let text = String::from_utf8_lossy(&chunk);
                    // Windows ConPTY queries cursor position (DSR `\x1b[6n`) on startup and
                    // waits for a CPR reply (`\x1b[1;1R`) before forwarding shell I/O.
                    if text.contains("\x1b[6n") {
                        session.write_input(b"\x1b[1;1R")?;
                        if !command_sent {
                            session.write_input(b"echo PENTA_PTY_OK\r\nexit\r\n")?;
                            command_sent = true;
                        }
                    }
                    captured.push_str(&text);
                    if strip_ansi(&captured).contains("PENTA_PTY_OK") {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    if !command_sent {
                        session.write_input(b"echo PENTA_PTY_OK\r\nexit\r\n")?;
                        command_sent = true;
                    }
                }
            }
        }
        let plain = strip_ansi(&captured);
        assert!(
            plain.contains("PENTA_PTY_OK"),
            "expected PENTA_PTY_OK in PTY output, got raw={captured:?} plain={plain:?}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn foreground_moves_to_a_job_and_back_to_the_shell()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        let (session, mut rx) = PtySession::spawn(&cfg, EventBus::new())?;
        // Drains output (so the shell never blocks on a full pty) until the foreground matches.
        let mut wait_for = async |want: bool| {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            while tokio::time::Instant::now() < deadline {
                if session.shell_in_foreground() == Some(want) {
                    return true;
                }
                let _ =
                    tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv()).await;
            }
            false
        };
        assert!(wait_for(true).await, "an idle shell holds the foreground");
        session.write_input(b"sleep 30\n")?;
        assert!(wait_for(false).await, "a running job takes the foreground");
        // The job's process is `bash` until it execs `sleep`.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while session.foreground_process().as_deref() != Some("sleep")
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(session.foreground_process().as_deref(), Some("sleep"));
        session.write_input(b"\x03")?;
        assert!(
            wait_for(true).await,
            "the shell gets the foreground back after the job"
        );
        assert_eq!(session.foreground_process(), None);
        Ok(())
    }

    /// Starts `shell` with integration installed in a scratch app folder (and `HOME` replaced by
    /// `home`, if given) and collects its output until `done` holds for it (or 30 s pass), after
    /// writing `input` once the first prompt is in.
    #[cfg(unix)]
    async fn integrated_output(
        label: &str,
        shell: &str,
        home: Option<&Path>,
        input: &[u8],
        done: impl Fn(&str) -> bool,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let app = std::env::temp_dir().join(format!(
            "penta-pty-integration-{label}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&app)?;
        let mut cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        cfg.shell = Some(ShellLaunch {
            program: PathBuf::from(shell),
            args: Vec::new(),
        });
        cfg.integration_dir = Some(install_shell_integration(&app)?);
        let (mut cmd, shell, args) = shell_command(&cfg);
        if let Some(home) = home {
            cmd.env("HOME", home);
            cmd.env_remove("PENTA_USER_ZDOTDIR");
        }
        let (session, mut rx) = PtySession::spawn_command(&cfg, EventBus::new(), cmd, shell, args)?;
        let mut out = String::new();
        let mut sent = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline && !done(&out) {
            if let Ok(Some(chunk)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                out.push_str(&String::from_utf8_lossy(&chunk));
            }
            if !sent && out.contains("\x1b]133;B\x1b\\") {
                session.write_input(input)?;
                sent = true;
            }
        }
        drop(session);
        let _ = std::fs::remove_dir_all(&app);
        Ok(out)
    }

    #[cfg(unix)]
    fn prompt_data(out: &str, at: usize) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let start = at + "\x1b]6973;prompt;".len();
        let len = out[start..]
            .find("\x1b\\")
            .ok_or("unterminated prompt data")?;
        Ok(serde_json::from_str(&out[start..start + len])?)
    }

    #[cfg(unix)]
    fn assert_prompt_marks(out: &str) -> Result<(), Box<dyn std::error::Error>> {
        for mark in [
            "\x1b]133;A\x1b\\",
            "\x1b]133;B\x1b\\",
            "\x1b]133;C\x1b\\",
            "\x1b]133;D;1\x1b\\",
            "\x1b]7;file://",
        ] {
            assert!(out.contains(mark), "missing {mark:?} in {out:?}");
        }
        let first = prompt_data(out, out.find("\x1b]6973;prompt;").ok_or("no prompt data")?)?;
        for key in [
            "cwd",
            "status",
            "duration_ms",
            "jobs",
            "venv",
            "user",
            "host",
            "git",
        ] {
            assert!(first.get(key).is_some(), "prompt data lacks {key}: {first}");
        }
        let last = prompt_data(out, out.rfind("\x1b]6973;prompt;").ok_or("no prompt data")?)?;
        assert_eq!(last["status"], 1, "the prompt after `false`: {last}");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zsh_integration_reports_prompts_commands_and_exit_status()
    -> Result<(), Box<dyn std::error::Error>> {
        if !Path::new("/bin/zsh").exists() {
            return Ok(());
        }
        let out = integrated_output("zsh", "/bin/zsh", None, b"false\n", |out| {
            out.matches("\x1b]133;A\x1b\\").count() >= 2
        })
        .await?;
        assert_prompt_marks(&out)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bash_integration_reports_prompts_commands_and_exit_status()
    -> Result<(), Box<dyn std::error::Error>> {
        if !Path::new("/bin/bash").exists() {
            return Ok(());
        }
        let out = integrated_output("bash", "/bin/bash", None, b"false\n", |out| {
            out.matches("\x1b]133;A\x1b\\").count() >= 2
        })
        .await?;
        assert_prompt_marks(&out)
    }

    /// A `.zshenv` that picks a ZDOTDIR only when none is set (`${ZDOTDIR:-...}`) must see it
    /// unset, as a shell started outside Penta would, so the files there load.
    #[cfg(unix)]
    #[tokio::test]
    async fn zsh_integration_follows_a_zdotdir_chosen_in_zshenv()
    -> Result<(), Box<dyn std::error::Error>> {
        if !Path::new("/bin/zsh").exists() {
            return Ok(());
        }
        let home = std::env::temp_dir().join(format!("penta-pty-zdotdir-{}", std::process::id()));
        let config = home.join(".config/zsh");
        std::fs::create_dir_all(&config)?;
        std::fs::write(
            home.join(".zshenv"),
            "export ZDOTDIR=${ZDOTDIR:-$HOME/.config/zsh}\n",
        )?;
        std::fs::write(
            config.join(".zshrc"),
            "alias penta_cfg_alias='echo PENTA_ALIAS_LOADED'\n",
        )?;
        let out = integrated_output(
            "zdotdir",
            "/bin/zsh",
            Some(&home),
            b"penta_cfg_alias; echo \"zd=[$ZDOTDIR]\"\n",
            |out| out.matches("\x1b]133;A\x1b\\").count() >= 2,
        )
        .await?;
        let _ = std::fs::remove_dir_all(&home);
        assert!(out.contains("PENTA_ALIAS_LOADED"), "{out:?}");
        assert!(
            out.contains(&format!("zd=[{}]", config.display())),
            "the user's ZDOTDIR is back for the session: {out:?}"
        );
        Ok(())
    }

    /// macOS's /etc/zshrc derives HISTFILE from ZDOTDIR while it still points at the integration
    /// folder; the history must stay in the user's own file all the same.
    #[cfg(unix)]
    #[tokio::test]
    async fn zsh_integration_keeps_history_in_the_users_file()
    -> Result<(), Box<dyn std::error::Error>> {
        if !Path::new("/bin/zsh").exists() {
            return Ok(());
        }
        let home = std::env::temp_dir().join(format!("penta-pty-histfile-{}", std::process::id()));
        std::fs::create_dir_all(&home)?;
        let out = integrated_output(
            "histfile",
            "/bin/zsh",
            Some(&home),
            b"echo \"hf=[$HISTFILE]\"\n",
            |out| out.matches("\x1b]133;A\x1b\\").count() >= 2,
        )
        .await?;
        let _ = std::fs::remove_dir_all(&home);
        assert!(
            !out.contains("shell-integration/zsh/.zsh_history"),
            "{out:?}"
        );
        let system_sets_it = std::fs::read_to_string("/etc/zshrc")
            .is_ok_and(|rc| rc.contains("HISTFILE=${ZDOTDIR:-$HOME}"));
        if system_sets_it {
            assert!(
                out.contains(&format!("hf=[{}/.zsh_history]", home.display())),
                "{out:?}"
            );
        }
        Ok(())
    }

    /// A background job started by the startup files keeps the probe's output pipe open after
    /// the shell exits; the probe still answers, well before the job ends.
    #[cfg(unix)]
    #[test]
    fn login_path_probe_survives_a_background_job_holding_its_output()
    -> Result<(), Box<dyn std::error::Error>> {
        if !Path::new("/bin/zsh").exists() {
            return Ok(());
        }
        let home = std::env::temp_dir().join(format!("penta-pty-probe-{}", std::process::id()));
        std::fs::create_dir_all(&home)?;
        std::fs::write(
            home.join(".zprofile"),
            "export PATH=/penta/probe:$PATH\nsleep 20 &\n",
        )?;
        let started = std::time::Instant::now();
        let path = ask_login_path("/bin/zsh", Some(&home), std::time::Duration::from_secs(3));
        let _ = std::fs::remove_dir_all(&home);
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        let path = path.ok_or("no PATH from the login shell")?;
        assert!(
            path.to_string_lossy().starts_with("/penta/probe:"),
            "{path:?}"
        );
        Ok(())
    }

    #[test]
    fn validate_command_for_review_rejects_embedded_newlines_and_control_chars()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(validate_command_for_review("echo hello")?, "echo hello");
        assert_eq!(
            validate_command_for_review("curl -i http://127.0.0.1:3000\r\n")?,
            "curl -i http://127.0.0.1:3000"
        );
        assert!(matches!(
            validate_command_for_review("echo ok\nrm -rf /"),
            Err(PtyError::UnsafeCommand(_))
        ));
        assert!(matches!(
            validate_command_for_review("echo ok\rwhoami"),
            Err(PtyError::UnsafeCommand(_))
        ));
        assert!(matches!(
            validate_command_for_review("echo ok\x1b[31m"),
            Err(PtyError::UnsafeCommand(_))
        ));
        assert!(matches!(
            validate_command_for_review("echo ok\u{2028}id"),
            Err(PtyError::UnsafeCommand(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn pty_paste_blocks_injection_resize_rejects_zero_and_drop_kills_child()
    -> Result<(), Box<dyn std::error::Error>> {
        let bus = EventBus::new();
        let mut events = bus.subscribe();
        let cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        let (session, mut rx) = PtySession::spawn(&cfg, bus)?;

        // Reject zero dimensions cleanly
        assert!(matches!(
            session.resize(0, 0),
            Err(PtyError::InvalidSize { cols: 0, rows: 0 })
        ));
        assert!(matches!(
            session.resize(80, 0),
            Err(PtyError::InvalidSize { cols: 80, rows: 0 })
        ));
        assert!(matches!(
            session.resize(0, 24),
            Err(PtyError::InvalidSize { cols: 0, rows: 24 })
        ));
        session.resize(100, 30)?;

        // Embedded newline paste must fail closed before writing to PTY
        assert!(matches!(
            session.paste_command_for_review("echo INJECTED_RUN\nwhoami"),
            Err(PtyError::UnsafeCommand(_))
        ));

        // Dropping session without calling exit must kill the child shell cleanly
        drop(session);

        // Drain rx until closed (EOF from killed child) within bounded timeout
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while rx.recv().await.is_some() {}
        })
        .await;
        assert!(closed.is_ok(), "PTY output stream should close after Drop");

        // Confirm TerminalCommandFinished event is published
        let finished = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Ok(ev) = events.recv().await {
                if ev.kind == EventKind::TerminalCommandFinished {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(finished, "expected TerminalCommandFinished event on Drop");
        Ok(())
    }
}

//! Cross-OS process sandbox runner for untrusted Tier-1 plugin binaries and helper tools.
//!
//! - Clears all ambient host secrets (`env_clear`) before spawning.
//! - Applies OS-native sandboxing where available (macOS Seatbelt `sandbox-exec`, Linux `bwrap`),
//!   with explicit backend reporting and strict timeout + bounded stdout/stderr caps on all OSes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Sensitive host credential directories masked/denied inside OS sandboxes.
pub const SENSITIVE_CREDENTIAL_SUBDIRS: &[&str] = &[".ssh", ".aws", ".kube", ".gnupg", ".docker"];

/// Dynamic-linker injection and shell-hook environment variables forbidden in `env_allowlist`.
pub const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "GLOBIGNORE",
    "PROMPT_COMMAND",
];

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sandboxed process timed out after {0}s")]
    TimedOut(u64),
    #[error("working directory does not exist: {0}")]
    InvalidWorkingDir(PathBuf),
    #[error("forbidden loader/shell-injection environment variable in allowlist: '{0}'")]
    ForbiddenEnvVar(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
    MacOsSeatbelt,
    LinuxBubblewrap,
    RestrictedSubprocess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProfile {
    pub working_dir: PathBuf,
    pub allow_network: bool,
    pub use_os_sandbox: bool,
    pub proxy_url: Option<String>,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
    #[serde(default)]
    pub env_allowlist: BTreeMap<String, String>,
}

impl SandboxProfile {
    #[must_use]
    pub fn for_workspace(working_dir: PathBuf, proxy_url: Option<String>) -> Self {
        Self {
            working_dir,
            allow_network: true,
            use_os_sandbox: true,
            proxy_url,
            timeout_secs: 60,
            max_output_bytes: 2 * 1024 * 1024,
            env_allowlist: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxOutcome {
    pub backend: SandboxBackend,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
}

/// Check whether an environment variable name is a forbidden dynamic-loader or shell-hook variable.
#[must_use]
pub fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    FORBIDDEN_ENV_KEYS.contains(&upper.as_str())
        || upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("BASH_FUNC_")
}

/// Return sensitive host credential directories under `home` (`.ssh`, `.aws`, `.kube`, `.gnupg`, `.docker`).
#[must_use]
pub fn sensitive_credential_paths(home: &Path) -> Vec<PathBuf> {
    SENSITIVE_CREDENTIAL_SUBDIRS
        .iter()
        .map(|sub| home.join(sub))
        .collect()
}

fn escape_seatbelt_string(path: &Path) -> String {
    path.display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// Generate a strict Apple Seatbelt (`.sb`) sandbox policy confining writes strictly to `working_dir`
/// and denying reads of host credential directories (`$HOME/.ssh`, `.aws`, `.kube`, `.gnupg`, `.docker`).
#[must_use]
pub fn render_macos_seatbelt_profile(working_dir: &Path, allow_network: bool) -> String {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    render_macos_seatbelt_profile_with_home(working_dir, allow_network, home.as_deref())
}

/// Deterministic variant of [`render_macos_seatbelt_profile`] with an explicit home directory.
#[must_use]
pub fn render_macos_seatbelt_profile_with_home(
    working_dir: &Path,
    allow_network: bool,
    home_dir: Option<&Path>,
) -> String {
    let escaped_wd = escape_seatbelt_string(working_dir);
    let mut deny_rules = String::from(
        "(deny file-read*\n\
         \x20\x20(regex #\"^/Users/[^/]+/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n\
         \x20\x20(regex #\"^/home/[^/]+/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n\
         \x20\x20(regex #\"^/(private/)?var/root/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n",
    );
    if let Some(home) = home_dir {
        let mut homes = vec![home.to_path_buf()];
        if let Ok(canon) = std::fs::canonicalize(home)
            && canon != home
        {
            homes.push(canon);
        }
        for h in homes {
            for cred_dir in sensitive_credential_paths(&h) {
                let esc = escape_seatbelt_string(&cred_dir);
                deny_rules.push_str(&format!("  (subpath \"{esc}\")\n"));
            }
        }
    }
    deny_rules.push_str(")\n");

    let net_rule = if allow_network {
        "(allow network-outbound)\n(allow network-inbound (local ip \"localhost:*\"))\n"
    } else {
        "(deny network*)\n"
    };
    format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         (allow mach-lookup)\n\
         (allow file-read*)\n\
         {deny_rules}\
         (allow file-write* (subpath \"{escaped_wd}\") (subpath \"/private/tmp\") (subpath \"/tmp\") (literal \"/dev/null\"))\n\
         {net_rule}"
    )
}

/// Build Linux `bwrap` arguments isolating writes to `working_dir` and masking `masked_dirs` via `--tmpfs`.
#[must_use]
pub fn build_linux_bwrap_args(
    working_dir: &Path,
    allow_network: bool,
    masked_dirs: &[PathBuf],
) -> Vec<String> {
    let wd = working_dir.display().to_string();
    let mut bwrap_args = vec![
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
    ];
    for dir in masked_dirs {
        if !working_dir.starts_with(dir) {
            bwrap_args.push("--tmpfs".to_string());
            bwrap_args.push(dir.display().to_string());
        }
    }
    bwrap_args.extend([
        "--bind".to_string(),
        wd.clone(),
        wd,
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
    ]);
    if !allow_network {
        bwrap_args.push("--unshare-net".to_string());
    }
    bwrap_args
}

/// Detect the strongest available OS sandbox backend on the current host.
#[must_use]
pub fn detect_sandbox_backend(use_os_sandbox: bool) -> SandboxBackend {
    if !use_os_sandbox {
        return SandboxBackend::RestrictedSubprocess;
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").exists() {
            return SandboxBackend::MacOsSeatbelt;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if which_in_path("bwrap").is_some() {
            return SandboxBackend::LinuxBubblewrap;
        }
    }
    SandboxBackend::RestrictedSubprocess
}

/// Execute `program` with `args` under `profile`, stripping ambient host secrets, rejecting
/// loader-injection env vars, capping output, and enforcing a hard wall-clock timeout.
pub async fn run_sandboxed_command(
    program: &str,
    args: &[String],
    profile: &SandboxProfile,
) -> Result<SandboxOutcome, SandboxError> {
    if !profile.working_dir.exists() {
        return Err(SandboxError::InvalidWorkingDir(profile.working_dir.clone()));
    }
    for key in profile.env_allowlist.keys() {
        if is_forbidden_env_key(key) {
            return Err(SandboxError::ForbiddenEnvVar(key.clone()));
        }
    }
    let canonical_wd =
        std::fs::canonicalize(&profile.working_dir).unwrap_or_else(|_| profile.working_dir.clone());
    let backend = detect_sandbox_backend(profile.use_os_sandbox);

    let mut cmd = match backend {
        SandboxBackend::MacOsSeatbelt => {
            let sb = render_macos_seatbelt_profile(&canonical_wd, profile.allow_network);
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(sb).arg(program).args(args);
            c
        }
        SandboxBackend::LinuxBubblewrap => {
            let masked_dirs: Vec<PathBuf> = std::env::var_os("HOME")
                .map(|home| {
                    sensitive_credential_paths(&PathBuf::from(home))
                        .into_iter()
                        .filter(|p| p.is_dir())
                        .collect()
                })
                .unwrap_or_default();
            let bwrap_args =
                build_linux_bwrap_args(&canonical_wd, profile.allow_network, &masked_dirs);
            let mut c = Command::new("bwrap");
            c.args(&bwrap_args).arg("--").arg(program).args(args);
            c
        }
        SandboxBackend::RestrictedSubprocess => {
            let mut c = Command::new(program);
            c.args(args);
            c
        }
    };

    // Strip ALL ambient secrets (`AWS_*`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GH_TOKEN`, etc.)
    cmd.env_clear();
    for safe_key in minimal_safe_env_keys() {
        if let Ok(val) = std::env::var(safe_key) {
            cmd.env(safe_key, val);
        }
    }
    cmd.env("HOME", &canonical_wd);
    cmd.env("TMPDIR", &canonical_wd);
    if let Some(proxy) = &profile.proxy_url {
        cmd.env("HTTP_PROXY", proxy);
        cmd.env("HTTPS_PROXY", proxy);
        cmd.env("http_proxy", proxy);
        cmd.env("https_proxy", proxy);
    }
    for (k, v) in &profile.env_allowlist {
        cmd.env(k, v);
    }

    cmd.current_dir(&canonical_wd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let started = Instant::now();
    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let cap = profile.max_output_bytes;

    let read_out = async move { read_bounded(stdout_pipe, cap).await };
    let read_err = async move { read_bounded(stderr_pipe, cap).await };

    let timeout = Duration::from_secs(profile.timeout_secs.max(1));
    let waited = tokio::time::timeout(timeout, async {
        let (out_res, err_res, status_res) = tokio::join!(read_out, read_err, child.wait());
        Ok::<_, std::io::Error>((out_res?, err_res?, status_res?))
    })
    .await;

    let ((stdout_bytes, out_trunc), (stderr_bytes, err_trunc), status) = match waited {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(e)) => return Err(SandboxError::Io(e)),
        Err(_) => {
            let _ = child.kill().await;
            return Err(SandboxError::TimedOut(profile.timeout_secs));
        }
    };

    Ok(SandboxOutcome {
        backend,
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
    })
}

async fn read_bounded<R>(
    mut reader: Option<R>,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(r) = reader.as_mut() else {
        return Ok((Vec::new(), false));
    };
    let mut out = Vec::new();
    let mut buf = [0_u8; 4096];
    let mut truncated = false;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < max_bytes {
            let take = n.min(max_bytes - out.len());
            out.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((out, truncated))
}

fn minimal_safe_env_keys() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &[
            "PATH",
            "Path",
            "SYSTEMROOT",
            "SystemRoot",
            "COMSPEC",
            "TEMP",
            "TMP",
        ]
    }
    #[cfg(not(windows))]
    {
        &["PATH", "LANG", "LC_ALL"]
    }
}

#[cfg(target_os = "linux")]
fn which_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_env_keys_blocks_loader_and_shell_injection_vars() {
        for bad in [
            "LD_PRELOAD",
            "ld_preload",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH",
            "IFS",
            "BASH_ENV",
            "ENV",
            "BASH_FUNC_evil%%",
        ] {
            assert!(is_forbidden_env_key(bad), "expected {bad} to be forbidden");
        }
        assert!(!is_forbidden_env_key("PENTA_RUN_ID"));
        assert!(!is_forbidden_env_key("RUST_LOG"));
    }

    #[test]
    fn linux_bwrap_args_mask_sensitive_credential_dirs_with_tmpfs() {
        let wd = PathBuf::from("/tmp/penta-ws");
        let home = PathBuf::from("/home/alice");
        let masked = sensitive_credential_paths(&home);
        let args = build_linux_bwrap_args(&wd, false, &masked);
        assert!(args.contains(&"--unshare-net".to_string()));
        for sub in SENSITIVE_CREDENTIAL_SUBDIRS {
            let expected = home.join(sub).display().to_string();
            let pos = args.iter().position(|a| a == &expected);
            assert!(pos.is_some(), "expected bwrap to mask {expected}");
            if let Some(idx) = pos {
                assert_eq!(
                    args.get(idx.saturating_sub(1)),
                    Some(&"--tmpfs".to_string())
                );
            }
        }
    }
}

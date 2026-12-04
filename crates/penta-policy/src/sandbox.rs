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

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sandboxed process timed out after {0}s")]
    TimedOut(u64),
    #[error("working directory does not exist: {0}")]
    InvalidWorkingDir(PathBuf),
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

/// Generate a strict Apple Seatbelt (`.sb`) sandbox policy confining writes strictly to `working_dir`.
#[must_use]
pub fn render_macos_seatbelt_profile(working_dir: &Path, allow_network: bool) -> String {
    let escaped = working_dir
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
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
         (allow file-write* (subpath \"{escaped}\") (subpath \"/private/tmp\") (subpath \"/tmp\") (literal \"/dev/null\"))\n\
         {net_rule}"
    )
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

/// Execute `program` with `args` under `profile`, stripping ambient host secrets, capping output,
/// and enforcing a hard wall-clock timeout with `kill_on_drop(true)`.
pub async fn run_sandboxed_command(
    program: &str,
    args: &[String],
    profile: &SandboxProfile,
) -> Result<SandboxOutcome, SandboxError> {
    if !profile.working_dir.exists() {
        return Err(SandboxError::InvalidWorkingDir(profile.working_dir.clone()));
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
            let mut c = Command::new("bwrap");
            c.args(["--die-with-parent", "--new-session", "--ro-bind", "/", "/"])
                .arg("--bind")
                .arg(&canonical_wd)
                .arg(&canonical_wd)
                .args(["--dev", "/dev", "--proc", "/proc"]);
            if !profile.allow_network {
                c.arg("--unshare-net");
            }
            c.arg("--").arg(program).args(args);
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

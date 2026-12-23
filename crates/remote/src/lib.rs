//! Policy-gated remote SSH host transport for Penta.
//!
//! Every remote connection passes through `penta-policy::evaluate_remote_host` before any
//! `ssh` child process is spawned, verifies the peer host key against the workspace's TOFU
//! `pinned_host_keys_v1` registry (fail-closed on mismatch), disables user/system SSH config
//! overrides and multiplexing, POSIX-escapes every remote argv element, and caps stdout/stderr
//! reads and wall-clock duration.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use domain::{HostRegistry, HostRoutingPrefs, PinnedHostKey, RemoteHostProfile};
use policy::{HostPolicyDecision, ScopePolicy, ValidatedRemoteHost, evaluate_remote_host};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Maximum remote file download size (16 MiB).
pub const MAX_REMOTE_DOWNLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Maximum remote command output captured per stream (4 MiB).
pub const MAX_REMOTE_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Default wall-clock timeout for a single remote SSH command execution.
pub const DEFAULT_REMOTE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum RemoteError {
    #[error("remote host blocked by penta-policy: {0}")]
    PolicyDenied(String),
    #[error("remote host requires explicit operator approval: {0}")]
    ApprovalRequired(String),
    #[error(
        "SSH host key mismatch for {host} (expected {expected}, got {observed}) — refusing connection"
    )]
    HostKeyMismatch {
        host: String,
        expected: String,
        observed: String,
    },
    #[error(
        "SSH host key for {host} is not pinned yet (fingerprint: {observed}) — explicit TOFU approval required"
    )]
    HostKeyUnpinned { host: String, observed: String },
    #[error("invalid remote argument: {0}")]
    InvalidInput(String),
    #[error("remote response exceeds limit ({0} bytes)")]
    ResponseTooLarge(usize),
    #[error("remote SSH command timed out after {0}s")]
    TimedOut(u64),
    #[error("SSH transport error: {0}")]
    Transport(String),
}

/// Result of checking an observed SSH host-key fingerprint against pinned keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TofuOutcome {
    Verified,
    FirstSeen { fingerprint: String },
    Mismatch { expected: String, observed: String },
}

/// Format canonical `host:port` authority (bracketing IPv6 addresses).
#[must_use]
pub fn format_host_authority(hostname: &str, port: u16) -> String {
    if hostname.contains(':') && !hostname.starts_with('[') {
        format!("[{hostname}]:{port}")
    } else {
        format!("{hostname}:{port}")
    }
}

/// Evaluate `observed_fingerprint` for `host_key_id` against `pinned_keys`.
#[must_use]
pub fn verify_tofu_fingerprint(
    pinned_keys: &BTreeMap<String, PinnedHostKey>,
    host_key_id: &str,
    observed_fingerprint: &str,
) -> TofuOutcome {
    match pinned_keys.get(host_key_id) {
        Some(pinned) if pinned.fingerprint_sha256 == observed_fingerprint => TofuOutcome::Verified,
        Some(pinned) => TofuOutcome::Mismatch {
            expected: pinned.fingerprint_sha256.clone(),
            observed: observed_fingerprint.to_string(),
        },
        None => TofuOutcome::FirstSeen {
            fingerprint: observed_fingerprint.to_string(),
        },
    }
}

/// Validate a remote profile against `penta-policy` before opening any transport,
/// returning the canonicalized [`ValidatedRemoteHost`].
pub fn authorize_remote_host(
    scope: &ScopePolicy,
    profile: &RemoteHostProfile,
    routing: &HostRoutingPrefs,
) -> Result<ValidatedRemoteHost, RemoteError> {
    let validated = evaluate_remote_host(
        scope,
        &profile.hostname,
        profile.port,
        &profile.username,
        profile.jump_host.as_deref(),
        routing.allow_private_lab_hosts,
    )
    .map_err(|err| RemoteError::PolicyDenied(err.to_string()))?;
    match validated.decision {
        HostPolicyDecision::Allow => Ok(validated),
        HostPolicyDecision::RequireApproval { reason } => {
            Err(RemoteError::ApprovalRequired(reason))
        }
    }
}

/// Output captured from a policy-gated remote command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// POSIX single-quote escape one argument so OpenSSH's remote `$SHELL -c` cannot interpret
/// metacharacters (`;`, `|`, `&`, `$()`, backticks, redirects, globs, spaces).
#[must_use]
pub fn posix_shell_escape(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Hardened OpenSSH argv builder consuming a policy-validated [`ValidatedRemoteHost`].
/// Disables user/global SSH configs (`-F none`), PTY allocation (`-T`), multiplexing,
/// canonicalization, forwarding, local commands, and arbitrary `ProxyCommand`, and POSIX-escapes
/// every element of `remote_argv`.
pub fn build_hardened_ssh_args(
    validated: &ValidatedRemoteHost,
    known_hosts_path: &str,
    remote_argv: &[String],
) -> Result<Vec<String>, RemoteError> {
    if remote_argv.is_empty() {
        return Err(RemoteError::InvalidInput(
            "remote command cannot be empty".to_string(),
        ));
    }
    if known_hosts_path.is_empty()
        || known_hosts_path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(RemoteError::InvalidInput(
            "known_hosts_path must be non-empty without whitespace or control characters"
                .to_string(),
        ));
    }
    let proxy_jump = validated
        .jump_host
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    let target = if validated.username.is_empty() {
        validated.hostname.clone()
    } else {
        format!("{}@{}", validated.username, validated.hostname)
    };
    let mut args = vec![
        "-F".to_string(),
        "none".to_string(),
        "-T".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        format!("UserKnownHostsFile={known_hosts_path}"),
        "-o".to_string(),
        "GlobalKnownHostsFile=/dev/null".to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        "PermitLocalCommand=no".to_string(),
        "-o".to_string(),
        "ProxyCommand=none".to_string(),
        "-o".to_string(),
        format!("ProxyJump={proxy_jump}"),
        "-o".to_string(),
        "ControlMaster=no".to_string(),
        "-o".to_string(),
        "ControlPath=none".to_string(),
        "-o".to_string(),
        "ControlPersist=no".to_string(),
        "-o".to_string(),
        "CanonicalizeHostname=no".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-p".to_string(),
        validated.port.to_string(),
        "--".to_string(),
        target,
    ];
    for arg in remote_argv {
        if arg.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
            return Err(RemoteError::InvalidInput(
                "control character refused in remote argument".to_string(),
            ));
        }
        args.push(posix_shell_escape(arg));
    }
    Ok(args)
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    cap: usize,
) -> Result<(Vec<u8>, bool), RemoteError> {
    let mut buf = Vec::new();
    reader
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .map_err(|e| RemoteError::Transport(e.to_string()))?;
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
    }
    Ok((buf, truncated))
}

/// Execute a policy-gated, TOFU-verified remote command using hardened OpenSSH flags,
/// bounded stream reads, and wall-clock timeout.
pub async fn exec_remote_ssh(
    scope: &ScopePolicy,
    registry: &HostRegistry,
    routing: &HostRoutingPrefs,
    profile: &RemoteHostProfile,
    known_hosts_path: &str,
    observed_fingerprint: &str,
    remote_argv: &[String],
) -> Result<RemoteExecOutput, RemoteError> {
    let validated = authorize_remote_host(scope, profile, routing)?;
    let host_key_id = format_host_authority(&validated.hostname, validated.port);
    match verify_tofu_fingerprint(&registry.pinned_keys, &host_key_id, observed_fingerprint) {
        TofuOutcome::Verified => {}
        TofuOutcome::FirstSeen { fingerprint } => {
            return Err(RemoteError::HostKeyUnpinned {
                host: host_key_id,
                observed: fingerprint,
            });
        }
        TofuOutcome::Mismatch { expected, observed } => {
            return Err(RemoteError::HostKeyMismatch {
                host: host_key_id,
                expected,
                observed,
            });
        }
    }

    let args = build_hardened_ssh_args(&validated, known_hosts_path, remote_argv)?;
    let mut command = Command::new("ssh");
    command
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    policy::stop::own_group(&mut command);
    let mut child = command
        .spawn()
        .map_err(|e| RemoteError::Transport(e.to_string()))?;
    let mut watch = policy::stop::watch_group(child.id(), policy::stop::WorkKind::Remote);

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| RemoteError::Transport("missing stdout pipe".to_string()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| RemoteError::Transport("missing stderr pipe".to_string()))?;

    let run = async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_bounded(stdout_pipe, MAX_REMOTE_OUTPUT_BYTES),
            read_bounded(stderr_pipe, MAX_REMOTE_OUTPUT_BYTES),
            child.wait(),
        );
        let (stdout_bytes, out_trunc) = out_res?;
        let (stderr_bytes, err_trunc) = err_res?;
        let status = status_res.map_err(|e| RemoteError::Transport(e.to_string()))?;
        Ok::<_, RemoteError>(RemoteExecOutput {
            exit_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            truncated: out_trunc || err_trunc,
        })
    };

    let output = tokio::time::timeout(DEFAULT_REMOTE_TIMEOUT, run)
        .await
        .map_err(|_| RemoteError::TimedOut(DEFAULT_REMOTE_TIMEOUT.as_secs()))??;
    watch.end();
    if watch.is_stopped() {
        return Err(RemoteError::Transport(policy::stop::Stopped.to_string()));
    }
    Ok(output)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use domain::HostSource;

    fn sample_profile(host: &str) -> RemoteHostProfile {
        RemoteHostProfile {
            id: "h1".to_string(),
            name: "Jump Box".to_string(),
            hostname: host.to_string(),
            port: 22,
            username: "analyst".to_string(),
            jump_host: None,
            identity_keychain_ref: None,
            source: HostSource::Manual,
            quiet_notices: false,
            share_sessions: false,
            forward_git_identity: false,
            state: Default::default(),
        }
    }

    #[test]
    fn policy_tofu_posix_escaping_and_hardened_ssh_flags_work() {
        let scope = ScopePolicy::default();
        let routing = HostRoutingPrefs {
            allow_private_lab_hosts: false,
            ..HostRoutingPrefs::default()
        };
        assert!(matches!(
            authorize_remote_host(&scope, &sample_profile("evil.example.com"), &routing),
            Err(RemoteError::PolicyDenied(_))
        ));

        let validated = ValidatedRemoteHost {
            hostname: "10.10.10.5".to_string(),
            port: 22,
            username: "analyst".to_string(),
            jump_host: None,
            decision: HostPolicyDecision::Allow,
        };
        assert_eq!(format_host_authority("::1", 22), "[::1]:22");
        assert_eq!(
            posix_shell_escape("foo; rm -rf 'bar'"),
            "'foo; rm -rf '\\''bar'\\'''"
        );

        let args = build_hardened_ssh_args(&validated, "/tmp/kh", &["ls".into(), "; id".into()])
            .expect("args");
        assert!(args.contains(&"-F".to_string()));
        assert!(args.contains(&"none".to_string()));
        assert!(args.contains(&"-T".to_string()));
        assert!(args.contains(&"GlobalKnownHostsFile=/dev/null".to_string()));
        assert!(args.contains(&"ControlMaster=no".to_string()));
        assert!(args.contains(&"ProxyJump=none".to_string()));
        assert_eq!(args.last().map(String::as_str), Some("'; id'"));
        assert!(build_hardened_ssh_args(&validated, "/tmp/bad path", &["id".into()]).is_err());

        let mut pinned = BTreeMap::new();
        pinned.insert(
            "10.10.10.5:22".to_string(),
            PinnedHostKey {
                authority: "10.10.10.5:22".to_string(),
                key_type: "ssh-ed25519".to_string(),
                fingerprint_sha256: "SHA256:abc".to_string(),
                pinned_at_ms: 1,
            },
        );
        assert_eq!(
            verify_tofu_fingerprint(&pinned, "10.10.10.5:22", "SHA256:abc"),
            TofuOutcome::Verified
        );
        assert!(matches!(
            verify_tofu_fingerprint(&pinned, "10.10.10.5:22", "SHA256:evil"),
            TofuOutcome::Mismatch { .. }
        ));
    }
}

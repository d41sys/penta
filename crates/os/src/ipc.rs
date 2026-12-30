//! Cross-OS local IPC endpoint computation (Unix domain socket vs Windows named pipe).

use std::path::{Path, PathBuf};

use thiserror::Error;

/// macOS `sockaddr_un.sun_path` holds 104 bytes including the trailing NUL terminator.
pub const MAX_UNIX_SUN_PATH_BYTES: usize = 103;

/// Platform-appropriate local IPC endpoint for `penta-daemon` and `penta-cli ctl`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcEndpoint {
    UnixSocket(PathBuf),
    WindowsNamedPipe(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpcPathError {
    #[error(
        "Unix socket path `{path}` is {len} bytes, exceeding the {MAX_UNIX_SUN_PATH_BYTES}-byte limit"
    )]
    UnixPathTooLong { path: String, len: usize },
}

/// Sanitize a user or workspace identifier into safe ASCII characters for Windows named pipes.
pub fn sanitize_pipe_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(32));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            if out.len() >= 32 {
                break;
            }
        }
    }
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

/// Compute a short, deterministic Unix socket path under `runtime_dir` (always hashed to avoid
/// hitting macOS's 104-byte `sun_path` limit even for deeply nested workspace paths).
pub fn unix_socket_path(runtime_dir: &Path, scope_key: &str) -> Result<PathBuf, IpcPathError> {
    let digest = blake3::hash(scope_key.as_bytes()).to_hex();
    let short_id = &digest[..12];
    let path = runtime_dir.join(format!("p-{short_id}.sock"));
    let len = path.to_string_lossy().len();
    if len > MAX_UNIX_SUN_PATH_BYTES {
        return Err(IpcPathError::UnixPathTooLong {
            path: path.display().to_string(),
            len,
        });
    }
    Ok(path)
}

/// Compute a deterministic, per-user Windows named pipe path (`\\.\pipe\penta-<user>-<hash>`).
pub fn windows_named_pipe(user_name: &str, scope_key: &str) -> String {
    let user = sanitize_pipe_segment(user_name);
    let digest = blake3::hash(scope_key.as_bytes()).to_hex();
    let short_id = &digest[..12];
    format!(r"\\.\pipe\penta-{user}-{short_id}")
}

/// Compute the active OS's local IPC endpoint for a given runtime dir, user name, and scope key.
pub fn daemon_endpoint(
    runtime_dir: &Path,
    user_name: &str,
    scope_key: &str,
) -> Result<IpcEndpoint, IpcPathError> {
    if cfg!(target_os = "windows") {
        Ok(IpcEndpoint::WindowsNamedPipe(windows_named_pipe(
            user_name, scope_key,
        )))
    } else {
        Ok(IpcEndpoint::UnixSocket(unix_socket_path(
            runtime_dir,
            scope_key,
        )?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_socket_hashes_deep_workspace_paths_under_sun_path_limit() -> Result<(), IpcPathError> {
        let runtime = PathBuf::from("/Users/tester/.penta/run");
        let deep_workspace = format!("/{}", "very_long_directory_segment/".repeat(20));
        let sock = unix_socket_path(&runtime, &deep_workspace)?;
        assert!(sock.to_string_lossy().len() <= MAX_UNIX_SUN_PATH_BYTES);
        assert!(sock.to_string_lossy().ends_with(".sock"));
        Ok(())
    }

    #[test]
    fn unix_socket_rejects_excessively_long_runtime_dir() {
        let huge_dir = PathBuf::from(format!("/tmp/{}", "a".repeat(120)));
        let err = unix_socket_path(&huge_dir, "workspace");
        assert!(matches!(err, Err(IpcPathError::UnixPathTooLong { .. })));
    }

    #[test]
    fn windows_named_pipe_sanitizes_user_and_hashes_scope() {
        let pipe = windows_named_pipe("Alice Smith!@#", "/work/engagement-1");
        assert!(pipe.starts_with(r"\\.\pipe\penta-alicesmith-"));
        assert_eq!(sanitize_pipe_segment("///"), "default");
    }
}

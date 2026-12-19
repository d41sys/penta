//! Cross-OS process sandbox runner for untrusted Tier-1 plugin binaries and helper tools.
//!
//! - Clears all ambient host secrets (`env_clear`) before spawning.
//! - Applies OS-native sandboxing where available (macOS Seatbelt `sandbox-exec`, Linux `bwrap`),
//!   with explicit backend reporting and strict timeout + bounded stdout/stderr caps on all OSes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;

use crate::egress_log::EgressTag;

/// Sensitive host credential directories masked/denied inside OS sandboxes.
pub const SENSITIVE_CREDENTIAL_SUBDIRS: &[&str] = &[".ssh", ".aws", ".kube", ".gnupg", ".docker"];

/// Further credential stores under the home folder, files and folders: token files, cloud CLI
/// logins, keychains and browser profiles (cookies, saved passwords).
pub const SENSITIVE_CREDENTIAL_EXTRA: &[&str] = &[
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".config/gh",
    ".config/hub",
    ".config/gcloud",
    ".config/git/credentials",
    ".azure",
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".mozilla",
    "Library/Keychains",
    "Library/Cookies",
    "Library/Safari",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Chromium",
    "Library/Application Support/Firefox",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Vivaldi",
    "Library/Application Support/Arc",
    "Library/Application Support/Slack",
    "Library/Application Support/discord",
    "Library/Application Support/1Password",
    "Library/Group Containers/2BUA8C4S2C.com.1password",
    ".vault-token",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".config/op",
    ".op",
    ".terraform.d",
    ".zsh_history",
    ".bash_history",
    ".local/share/fish/fish_history",
    ".python_history",
    ".psql_history",
    ".mysql_history",
    ".node_repl_history",
    ".config/Slack",
    ".config/vivaldi",
    ".config/discord",
    ".Xauthority",
    ".ICEauthority",
];

/// Programs that hand work to a service outside the sandbox (LaunchServices, Apple Events,
/// launchd), so a sandboxed tool may not run them: `open https://…` would send data out past
/// the network rules and start apps unconfined.
pub const SEATBELT_DENIED_EXEC: &[&str] = &[
    "/usr/bin/open",
    "/bin/launchctl",
    "/usr/bin/osascript",
    "/usr/bin/osacompile",
    "/usr/bin/automator",
    "/usr/bin/shortcuts",
    "/usr/bin/lsappinfo",
];

/// The Mach services behind [`SEATBELT_DENIED_EXEC`], denied as well so a copy of `open` (or a
/// script calling the frameworks directly) gets nowhere either.
const SEATBELT_DENIED_MACH: &str = "(deny mach-lookup\n\
     \x20\x20(global-name \"com.apple.coreservices.launchservicesd\")\n\
     \x20\x20(global-name \"com.apple.coreservices.appleevents\")\n\
     \x20\x20(global-name \"com.apple.coreservices.quarantine-resolver\")\n\
     \x20\x20(global-name-regex #\"^com\\.apple\\.lsd\\.\")\n\
     \x20\x20(global-name-regex #\"^com\\.apple\\.pasteboard\\.\"))\n";

/// Host service paths a Linux sandbox hides: the user's runtime folder (D-Bus session bus,
/// `systemd --user`) and the Docker and system D-Bus sockets. A read-only bind does not stop
/// `connect()` on a socket, so these are covered over instead.
#[must_use]
pub fn linux_host_service_paths(uid: u32) -> Vec<PathBuf> {
    vec![
        PathBuf::from(format!("/run/user/{uid}")),
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from("/run/docker.sock"),
        PathBuf::from("/run/dbus/system_bus_socket"),
        PathBuf::from("/var/run/dbus/system_bus_socket"),
    ]
}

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
    #[error("proxy-only networking cannot be enforced here: {0}")]
    ProxyOnlyUnavailable(String),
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
    /// With `allow_network`, allow outbound connections only to the loopback port of
    /// `proxy_url`. Only the macOS Seatbelt backend can enforce this (see
    /// [`proxy_only_enforced`]); elsewhere the process can still connect directly, and with no
    /// usable `proxy_url` Seatbelt denies all network access.
    #[serde(default)]
    pub proxy_only: bool,
    /// Folders an OS-sandboxed process may not read (this workspace's data, `~/.penta`), on
    /// top of the credential stores always denied. The working folder stays readable.
    #[serde(default)]
    pub deny_read: Vec<PathBuf>,
    /// Folders inside [`Self::deny_read`] that stay readable (the plugin's own folder).
    #[serde(default)]
    pub allow_read: Vec<PathBuf>,
    /// The job this process runs for, and on Linux how it reaches the proxy; see
    /// [`EgressConfinement`].
    #[serde(default)]
    pub egress: Option<EgressConfinement>,
    /// With `proxy_only`, loopback ports besides the proxy's the process may bind and connect
    /// to (a tool that runs its own local server). Seatbelt names them in its rules, and only
    /// ports from 1024 up, at most [`MAX_LOCAL_PORTS`] of them, are written; the rest are
    /// ignored. On Linux the empty network namespace already has a private loopback.
    /// Seatbelt matches the port, not its owner (see `runtime.host.local_ports`).
    #[serde(default)]
    pub local_ports: Vec<u16>,
}

/// What a proxy-only process needs beyond the profile: whose traffic it is, and on Linux the
/// way out. Linux gives the process an empty network namespace; the only route is a Unix
/// socket of the proxy (`host_socket`, one per job) that `relay_helper` (the `penta` binary)
/// exposes inside the namespace as a loopback port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressConfinement {
    pub tag: EgressTag,
    #[serde(default)]
    pub host_socket: Option<PathBuf>,
    #[serde(default)]
    pub relay_helper: Option<PathBuf>,
}

/// Loopback port of the relay inside a Linux sandbox's network namespace.
pub const EGRESS_RELAY_PORT: u16 = 3128;
/// Where the proxy's per-job socket appears inside a Linux sandbox. `/tmp` is the one place
/// bwrap can create a mount point, because the root is bound read-only.
pub const EGRESS_SOCKET_IN_SANDBOX: &str = "/tmp/penta-proxy.sock";

/// Whether `backend` can hold a process to the proxy when [`SandboxProfile::proxy_only`] is
/// set: Seatbelt by naming the proxy port, bubblewrap by an empty network namespace whose only
/// route is the proxy's Unix socket. Without an OS sandbox, and on Windows (no network
/// confinement reachable without `unsafe`), nothing holds the process, so such a run is refused.
#[must_use]
pub fn proxy_only_enforced(backend: SandboxBackend) -> bool {
    matches!(
        backend,
        SandboxBackend::MacOsSeatbelt | SandboxBackend::LinuxBubblewrap
    )
}

/// Why `backend` cannot run a proxy-only tool, for an error shown to the operator.
#[must_use]
pub fn proxy_only_unavailable_reason() -> &'static str {
    if cfg!(windows) {
        "Windows has no network confinement Penta can apply (an AppContainer needs unsafe code or an unreviewed dependency), so a tool that must use the proxy cannot run here"
    } else if cfg!(target_os = "linux") {
        "bubblewrap (bwrap) was not found or is not usable; install it and allow unprivileged user namespaces"
    } else {
        "this machine has no OS sandbox (sandbox-exec or bwrap)"
    }
}

/// The proxy URL a process inside the sandbox must use: on Linux the relay's loopback port, else
/// the profile's own.
#[must_use]
pub fn sandbox_proxy_url(profile: &SandboxProfile) -> Option<String> {
    effective_proxy_url(profile, detect_sandbox_backend(profile.use_os_sandbox))
}

fn effective_proxy_url(profile: &SandboxProfile, backend: SandboxBackend) -> Option<String> {
    if profile.allow_network && profile.proxy_only && backend == SandboxBackend::LinuxBubblewrap {
        Some(format!("http://127.0.0.1:{EGRESS_RELAY_PORT}"))
    } else {
        profile.proxy_url.clone()
    }
}

/// The port of a loopback proxy URL (`http://127.0.0.1:8788`, `http://localhost:8788`,
/// `http://[::1]:8788`); `None` for any other host or a URL without a port.
#[must_use]
pub fn loopback_proxy_port(proxy_url: &str) -> Option<u16> {
    let rest = proxy_url
        .strip_prefix("http://")
        .or_else(|| proxy_url.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    let (host, port) = authority.rsplit_once(':')?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return None;
    }
    port.parse::<u16>().ok().filter(|p| *p != 0)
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
            proxy_only: false,
            deny_read: Vec::new(),
            allow_read: Vec::new(),
            egress: None,
            local_ports: Vec::new(),
        }
    }

    /// A profile for the container CLI (`docker compose`) run in `working_dir`.
    ///
    /// The CLI only asks the container daemon over its socket, and the OS sandbox hides that
    /// socket, so it runs without the OS sandbox: the environment is still stripped (see
    /// [`SandboxProfile::env_allowlist`] for what the CLI needs), the output is capped and the
    /// time is bounded. The containers themselves are the isolation boundary.
    #[must_use]
    pub fn for_container_runtime(working_dir: PathBuf, timeout_secs: u64) -> Self {
        Self {
            use_os_sandbox: false,
            timeout_secs,
            ..Self::for_workspace(working_dir, None)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxOutcome {
    pub backend: SandboxBackend,
    pub exit_code: i32,
    /// The signal that ended the process, when one did (`exit_code` is then -1). Under
    /// bubblewrap the kernel's signal is not visible: a child that died of signal `n` shows up
    /// as exit code `128 + n`, and that is read back as the signal. A program that itself exits
    /// with such a code is indistinguishable there, so the signal is a strong hint, not proof,
    /// on that backend.
    #[serde(default)]
    pub signal: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
}

/// The signal that ended `status`, on platforms that report one. Bubblewrap runs the program
/// as a child and exits `128 + n` itself when that child dies of signal `n`, so under it the
/// shell convention is all there is to read; a program that exits 139 by choice looks the same
/// there. On the other backends only a real signal counts.
fn exit_signal(backend: SandboxBackend, status: &std::process::ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        signal_of(backend, status.signal(), status.code())
    }
    #[cfg(not(unix))]
    {
        let _ = (backend, status);
        None
    }
}

fn signal_of(backend: SandboxBackend, signal: Option<i32>, code: Option<i32>) -> Option<i32> {
    match (signal, code) {
        (Some(s), _) => Some(s),
        (None, Some(c))
            if backend == SandboxBackend::LinuxBubblewrap && (129..=159).contains(&c) =>
        {
            Some(c - 128)
        }
        _ => None,
    }
}

/// Which pipe a streamed line came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// Receives each line a streamed process prints, already cleaned (see
/// [`run_sandboxed_command_streaming`]).
pub type OutputCallback = Arc<dyn Fn(OutputStream, &str) + Send + Sync>;

/// How a streamed run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamedOutcome {
    /// The process exited on its own; the outcome holds the capped output as well.
    Exited(SandboxOutcome),
    /// The caller cancelled; the process and its process group were killed.
    Cancelled { duration_ms: u64 },
}

/// How long a streamed run's output readers may run on after the process exits.
const EXIT_GRACE: Duration = Duration::from_secs(2);

/// Longest line handed to the callback; a longer run without a line break is cut here.
pub const MAX_STREAM_LINE_BYTES: usize = 8 * 1024;

/// Check whether an environment variable name is a forbidden dynamic-loader or shell-hook variable.
#[must_use]
pub fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    FORBIDDEN_ENV_KEYS.contains(&upper.as_str())
        || upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("BASH_FUNC_")
}

/// Return sensitive host credential paths under `home`: [`SENSITIVE_CREDENTIAL_SUBDIRS`] then
/// [`SENSITIVE_CREDENTIAL_EXTRA`].
#[must_use]
pub fn sensitive_credential_paths(home: &Path) -> Vec<PathBuf> {
    SENSITIVE_CREDENTIAL_SUBDIRS
        .iter()
        .chain(SENSITIVE_CREDENTIAL_EXTRA)
        .map(|sub| home.join(sub))
        .collect()
}

/// [`SENSITIVE_CREDENTIAL_EXTRA`] as one regex alternation for Seatbelt.
fn credential_extra_regex() -> String {
    SENSITIVE_CREDENTIAL_EXTRA
        .iter()
        .map(|p| {
            p.chars().fold(String::new(), |mut out, c| {
                if ".+*?()[]{}|^$\\".contains(c) {
                    out.push('\\');
                }
                out.push(c);
                out
            })
        })
        .collect::<Vec<_>>()
        .join("|")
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
    let net_rule = if allow_network {
        "(allow network-outbound)\n(allow network-inbound (local ip \"localhost:*\"))\n"
    } else {
        "(deny network*)\n"
    };
    seatbelt_profile(working_dir, net_rule, home_dir)
}

/// Most local server ports a proxy-only profile names.
pub const MAX_LOCAL_PORTS: usize = 4;

/// The ports a profile may name: unprivileged, distinct, and few.
fn allowed_local_ports(ports: &[u16]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for port in ports.iter().copied().filter(|p| *p >= 1024) {
        if out.len() < MAX_LOCAL_PORTS && !out.contains(&port) {
            out.push(port);
        }
    }
    out
}

/// [`render_macos_seatbelt_profile_with_home`] whose only network access is outbound to
/// `localhost:<proxy_port>`; `None` denies all network access.
#[must_use]
pub fn render_macos_seatbelt_proxy_only_profile(
    working_dir: &Path,
    proxy_port: Option<u16>,
    local_ports: &[u16],
    home_dir: Option<&Path>,
) -> String {
    let mut net_rule = match proxy_port {
        Some(port) => {
            format!("(deny network*)\n(allow network-outbound (remote ip \"localhost:{port}\"))\n")
        }
        None => "(deny network*)\n".to_string(),
    };
    for port in allowed_local_ports(local_ports) {
        net_rule.push_str(&format!(
            "(allow network-bind (local ip \"localhost:{port}\"))\n\
             (allow network-inbound (local ip \"localhost:{port}\"))\n\
             (allow network-outbound (remote ip \"localhost:{port}\"))\n"
        ));
    }
    seatbelt_profile(working_dir, &net_rule, home_dir)
}

fn seatbelt_profile(working_dir: &Path, net_rule: &str, home_dir: Option<&Path>) -> String {
    let escaped_wd = escape_seatbelt_string(working_dir);
    let deny_rules = credential_deny_rules(home_dir);
    let denied_exec: String = SEATBELT_DENIED_EXEC
        .iter()
        .map(|p| format!(" (literal \"{p}\")"))
        .collect();
    // Outbound unix sockets (the Docker socket is root in the Docker VM) are denied in every
    // profile; only the system resolver stays reachable where the network is allowed at all.
    format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (deny process-exec{denied_exec})\n\
         (allow process-fork)\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         (allow mach-lookup)\n\
         {SEATBELT_DENIED_MACH}\
         (allow file-read*)\n\
         {deny_rules}\
         (allow file-write* (subpath \"{escaped_wd}\") (literal \"/dev/null\"))\n\
         {net_rule}\
         (deny network-outbound (remote unix-socket))\n{resolver}",
        resolver = if net_rule.contains("(allow network-outbound)") {
            "(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))\n"
        } else {
            ""
        }
    )
}

/// The Seatbelt rule denying reads of the credential stores (by name under any home, and the
/// current home's paths literally, its canonical form too).
fn credential_deny_rules(home_dir: Option<&Path>) -> String {
    let extra = credential_extra_regex();
    let mut deny_rules = format!(
        "(deny file-read*\n\
         \x20\x20(regex #\"^/Users/[^/]+/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n\
         \x20\x20(regex #\"^/home/[^/]+/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n\
         \x20\x20(regex #\"^/(private/)?var/root/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n\
         \x20\x20(regex #\"^/(Users|home)/[^/]+/({extra})(/|$)\")\n"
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
    deny_rules
}

/// Seatbelt rules appended after a profile: `deny` folders become unreadable, then `allow`
/// folders and the working folder are readable again (a later rule wins), and then the
/// credential stores are denied again, so an allowed folder that holds one (a workspace that
/// is the home folder) does not make it readable.
fn seatbelt_read_rules(
    deny: &[PathBuf],
    allow: &[PathBuf],
    working_dir: &Path,
    home_dir: Option<&Path>,
) -> String {
    if deny.is_empty() {
        return String::new();
    }
    let paths = |list: &[PathBuf]| -> String {
        list.iter()
            .flat_map(|p| {
                let mut v = vec![p.clone()];
                if let Ok(c) = std::fs::canonicalize(p)
                    && &c != p
                {
                    v.push(c);
                }
                v
            })
            .map(|p| format!(" (subpath \"{}\")", escape_seatbelt_string(&p)))
            .collect()
    };
    let mut allowed = allow.to_vec();
    allowed.push(working_dir.to_path_buf());
    format!(
        "(deny file-read*{})\n(allow file-read*{})\n{}",
        paths(deny),
        paths(&allowed),
        credential_deny_rules(home_dir)
    )
}

/// The owner-only folder holding the run tag files (`~/.penta/run-tags`), which no run can
/// read: it is denied to every OS-sandboxed run.
fn run_tag_dir() -> PathBuf {
    match std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        Some(home) => PathBuf::from(home).join(".penta").join("run-tags"),
        None => std::env::temp_dir().join("penta-run-tags"),
    }
}

/// Create [`run_tag_dir`] owner-only (0700), tightening it if it already exists.
fn prepare_run_tag_dir() -> std::io::Result<PathBuf> {
    let dir = run_tag_dir();
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

/// Build Linux `bwrap` arguments isolating writes to `working_dir` and masking `masked_dirs` via `--tmpfs`.
#[must_use]
pub fn build_linux_bwrap_args(
    working_dir: &Path,
    allow_network: bool,
    masked_dirs: &[PathBuf],
) -> Vec<String> {
    build_linux_bwrap_args_with_reads(working_dir, allow_network, masked_dirs, &[], &[], None)
}

/// [`build_linux_bwrap_args`] that also hides the `deny_read` folders (an empty tmpfs) and
/// binds the `allow_read` folders inside them back read-only.
///
/// With `proxy_socket` the process gets an empty network namespace (`--unshare-net`, no matter
/// `allow_network`) and the proxy's per-job Unix socket bound at [`EGRESS_SOCKET_IN_SANDBOX`]:
/// the only way out.
#[must_use]
pub fn build_linux_bwrap_args_with_reads(
    working_dir: &Path,
    allow_network: bool,
    masked_dirs: &[PathBuf],
    deny_read: &[PathBuf],
    allow_read: &[PathBuf],
    proxy_socket: Option<&Path>,
) -> Vec<String> {
    let wd = working_dir.display().to_string();
    let mut bwrap_args = vec![
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        // Its own PID namespace: when bwrap dies, everything started inside is killed, even a
        // process that left the process group.
        "--unshare-pid".to_string(),
        "--unshare-ipc".to_string(),
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
    ];
    // Each run gets its own empty `/tmp` (X11 sockets and other runs' files are not there).
    bwrap_args.extend(["--tmpfs".to_string(), "/tmp".to_string()]);
    if let Some(socket) = proxy_socket {
        bwrap_args.extend([
            "--bind".to_string(),
            socket.display().to_string(),
            EGRESS_SOCKET_IN_SANDBOX.to_string(),
        ]);
    }
    // A proxy-only process gets no host unix socket but its own: `/run` (the system bus,
    // the resolver, the container engines) and the folder the job sockets live in are covered,
    // and so is `~/.penta`, where other jobs' sockets and the workspace's data are.
    let mut proxy_only_masks = Vec::new();
    if let Some(socket) = proxy_socket {
        bwrap_args.extend(["--tmpfs".to_string(), "/run".to_string()]);
        let var_run = Path::new("/var/run");
        if var_run
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            bwrap_args.extend(["--tmpfs".to_string(), "/var/run".to_string()]);
        }
        proxy_only_masks.extend(socket.parent().map(Path::to_path_buf));
        proxy_only_masks.extend(
            std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(|h| PathBuf::from(h).join(".penta")),
        );
        proxy_only_masks.retain(|p| p.is_dir() && !p.starts_with("/run") && !p.starts_with("/tmp"));
    }
    // A folder is covered with an empty tmpfs; a file or socket that exists is covered with
    // `/dev/null` (a tmpfs cannot be mounted on a non-folder).
    for path in masked_dirs
        .iter()
        .filter(|p| proxy_socket.is_none() || !p.starts_with("/run"))
        .chain(deny_read)
        .chain(&proxy_only_masks)
    {
        // A credential folder holding the working folder is left alone; a denied data
        // folder holding it is hidden and the working folder is bound back below.
        if working_dir.starts_with(path) && masked_dirs.contains(path) {
            continue;
        }
        let shown = path.display().to_string();
        if path.exists() && !path.is_dir() {
            bwrap_args.extend(["--ro-bind".to_string(), "/dev/null".to_string(), shown]);
        } else {
            bwrap_args.extend(["--tmpfs".to_string(), shown]);
        }
    }
    for path in allow_read {
        let shown = path.display().to_string();
        bwrap_args.extend(["--ro-bind".to_string(), shown.clone(), shown]);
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
    // Every other Unix socket on the host's filesystem is covered too, after the folders
    // bound back in above, so the process cannot connect to a service through a path it can
    // still see.
    if proxy_socket.is_some() && cfg!(target_os = "linux") {
        let mut covered = proxy_only_masks.clone();
        covered.extend(masked_dirs.iter().cloned());
        bwrap_args.extend(socket_mask_args(
            &host_unix_sockets(),
            &covered,
            working_dir,
        ));
    }
    // A credential path inside a folder bound back (a workspace that is the home folder) is
    // hidden again: the later mount wins.
    for path in masked_dirs {
        let rebound = allow_read.iter().any(|a| path.starts_with(a) && path != a)
            || (path.starts_with(working_dir) && path != working_dir);
        if !rebound {
            continue;
        }
        let shown = path.display().to_string();
        if path.exists() && !path.is_dir() {
            bwrap_args.extend(["--ro-bind".to_string(), "/dev/null".to_string(), shown]);
        } else {
            bwrap_args.extend(["--tmpfs".to_string(), shown]);
        }
    }
    if !allow_network || proxy_socket.is_some() {
        bwrap_args.push("--unshare-net".to_string());
    }
    bwrap_args
}

/// How long the host's socket list is reused, how long and how deep one walk may go, and how
/// many sockets it keeps.
const SOCKET_SCAN_TTL: Duration = Duration::from_secs(60);
const SOCKET_SCAN_BUDGET: Duration = Duration::from_secs(5);
const SOCKET_SCAN_DEPTH: usize = 10;
const SOCKET_SCAN_MAX: usize = 512;
/// A folder with this many sockets in it is covered whole instead of socket by socket.
const SOCKETS_PER_FOLDER_MASK: usize = 8;

/// The Unix sockets on the host's root filesystem (not `/proc`, `/sys`, `/dev`, and not other
/// mounts, network ones included), found once per minute and shared by every profile built in
/// the meantime. The walk is bounded in time, depth and count: what it misses the in-sandbox
/// probe still reports.
#[must_use]
pub fn host_unix_sockets() -> Arc<Vec<PathBuf>> {
    static CACHE: std::sync::Mutex<Option<(Instant, Arc<Vec<PathBuf>>)>> =
        std::sync::Mutex::new(None);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((at, found)) = cache.as_ref()
        && at.elapsed() < SOCKET_SCAN_TTL
    {
        return Arc::clone(found);
    }
    let found = Arc::new(scan_unix_sockets(Path::new("/")));
    *cache = Some((Instant::now(), Arc::clone(&found)));
    found
}

#[cfg(unix)]
fn scan_unix_sockets(root: &Path) -> Vec<PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(root_meta) = std::fs::metadata(root) else {
        return Vec::new();
    };
    let root_dev = root_meta.dev();
    let skip = ["/proc", "/sys", "/dev", "/run", "/var/run", "/tmp"].map(Path::new);
    let deadline = Instant::now() + SOCKET_SCAN_BUDGET;
    let mut found = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    while let Some((dir, depth)) = stack.pop() {
        if Instant::now() > deadline || found.len() >= SOCKET_SCAN_MAX {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_socket() {
                found.push(path);
            } else if kind.is_dir()
                && depth < SOCKET_SCAN_DEPTH
                && !skip.iter().any(|s| path == *s)
                && entry.metadata().is_ok_and(|m| m.dev() == root_dev)
            {
                stack.push((path, depth + 1));
            }
        }
    }
    found.sort();
    found
}

#[cfg(not(unix))]
fn scan_unix_sockets(_root: &Path) -> Vec<PathBuf> {
    Vec::new()
}

/// The mounts that hide `sockets`: a socket is covered with `/dev/null`, a folder holding
/// many of them with an empty tmpfs (unless it holds the working folder or is a top-level
/// folder). Sockets already under a hidden folder in `covered` are left out.
fn socket_mask_args(sockets: &[PathBuf], covered: &[PathBuf], working_dir: &Path) -> Vec<String> {
    let mut args = Vec::new();
    let mut per_folder: BTreeMap<&Path, Vec<&PathBuf>> = BTreeMap::new();
    for socket in sockets
        .iter()
        .filter(|s| !covered.iter().any(|c| s.starts_with(c)))
    {
        if let Some(parent) = socket.parent() {
            per_folder.entry(parent).or_default().push(socket);
        }
    }
    for (folder, group) in per_folder {
        if group.len() >= SOCKETS_PER_FOLDER_MASK
            && folder.components().count() > 2
            && !working_dir.starts_with(folder)
        {
            args.extend(["--tmpfs".to_string(), folder.display().to_string()]);
        } else {
            for socket in group {
                args.extend([
                    "--ro-bind".to_string(),
                    "/dev/null".to_string(),
                    socket.display().to_string(),
                ]);
            }
        }
    }
    args
}

/// The command a Linux sandbox runs for a proxy-only process: `relay_helper` listens on the
/// relay port inside the namespace, forwards it to the proxy socket, and runs the program.
#[must_use]
pub fn egress_relay_argv(relay_helper: &Path, program: &str, args: &[String]) -> Vec<String> {
    let mut argv = vec![
        relay_helper.display().to_string(),
        "egress-relay".to_string(),
        "--listen".to_string(),
        format!("127.0.0.1:{EGRESS_RELAY_PORT}"),
        "--unix".to_string(),
        EGRESS_SOCKET_IN_SANDBOX.to_string(),
        "--".to_string(),
        program.to_string(),
    ];
    argv.extend(args.iter().cloned());
    argv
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

/// A [`Command`] that runs `program` under `profile` (env cleared, the OS sandbox of this
/// host, proxy-only networking when the profile asks for it), for callers that manage the
/// child themselves, such as an ACP agent that keeps its stdio open. The caller sets stdio
/// and anything else it needs; a run refused by [`run_sandboxed_command`] is refused here.
pub fn wrap_command(
    program: &str,
    args: &[String],
    profile: &SandboxProfile,
) -> Result<Command, SandboxError> {
    build_sandboxed_command(program, args, profile, false).map(|(cmd, _)| cmd)
}

/// What [`verify_confinement`] observed from inside the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfinementReport {
    pub backend: SandboxBackend,
    pub proxy_only: bool,
    /// A connection to a loopback port that is not the proxy's failed.
    pub direct_connect_blocked: bool,
    /// The proxy's port could be reached.
    pub proxy_reachable: bool,
    /// Unix sockets of the host the process can see anywhere on the root filesystem (and in
    /// `/run`, `/var/run` and `~/.penta`), where it could reach a service or another job's
    /// socket, not counting its own. Zero when confined.
    pub host_sockets_visible: u32,
}

impl ConfinementReport {
    /// A proxy-only job may start: nothing but the proxy is reachable, and the proxy is.
    #[must_use]
    pub const fn holds(&self) -> bool {
        self.direct_connect_blocked && self.proxy_reachable && self.host_sockets_visible == 0
    }
}

/// Prove the confinement of a proxy-only `profile` before a job starts: from inside the same
/// sandbox, connect to a loopback listener Penta opened just for this (it is not the proxy), and
/// to the proxy's port. The first must fail and the second succeed. A decoy on loopback rather
/// than a public address, so the answer does not depend on the machine being online.
pub async fn verify_confinement(
    profile: &SandboxProfile,
) -> Result<ConfinementReport, SandboxError> {
    let backend = detect_sandbox_backend(profile.use_os_sandbox);
    let proxy_port = match (
        profile.allow_network && profile.proxy_only,
        effective_proxy_url(profile, backend),
    ) {
        (true, Some(url)) => loopback_proxy_port(&url),
        _ => None,
    };
    let Some(proxy_port) = proxy_port else {
        return Ok(ConfinementReport {
            backend,
            proxy_only: false,
            direct_connect_blocked: false,
            proxy_reachable: false,
            host_sockets_visible: 0,
        });
    };
    let decoy = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let decoy_port = decoy.local_addr()?.port();
    // Only Linux gives the process a view of host sockets it could connect to (Seatbelt
    // refuses the connection itself), so only there is the filesystem searched for them.
    let sockets = if backend == SandboxBackend::LinuxBubblewrap {
        format!(
            "echo sockets=$({{ find / -xdev \\( -path /proc -o -path /sys -o -path /dev \\) -prune -o -type s -exec test -S {{}} \\; -print; \
             find /run /var/run \"${{HOME:-/nonexistent}}/.penta\" -type s -exec test -S {{}} \\; -print; }} 2>/dev/null \
             | grep -vxF '{EGRESS_SOCKET_IN_SANDBOX}' | wc -l)"
        )
    } else {
        "echo sockets=0".to_string()
    };
    let probe = format!(
        "probe() {{ (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && echo open || echo closed; }}; \
         echo direct=$(probe {decoy_port}); echo proxy=$(probe {proxy_port}); {sockets}"
    );
    let mut probe_profile = profile.clone();
    // The search of a large root filesystem takes a while on Linux.
    probe_profile.timeout_secs = if backend == SandboxBackend::LinuxBubblewrap {
        90
    } else {
        15
    };
    probe_profile.max_output_bytes = 4096;
    let outcome =
        run_sandboxed_command("/bin/bash", &["-c".to_string(), probe], &probe_profile).await?;
    // The decoy saw a connection if the process got through, whatever it printed.
    let decoy_hit = tokio::time::timeout(Duration::from_millis(200), decoy.accept())
        .await
        .is_ok();
    Ok(ConfinementReport {
        backend,
        proxy_only: true,
        direct_connect_blocked: outcome.stdout.contains("direct=closed") && !decoy_hit,
        proxy_reachable: outcome.stdout.contains("proxy=open"),
        // Only Linux gives the process a view of host sockets it could connect to; Seatbelt
        // refuses the connection itself.
        host_sockets_visible: if backend == SandboxBackend::LinuxBubblewrap {
            outcome
                .stdout
                .lines()
                .find_map(|l| l.strip_prefix("sockets="))
                .and_then(|n| n.trim().parse().ok())
                .unwrap_or(u32::MAX)
        } else {
            0
        },
    })
}

/// Execute `program` with `args` under `profile`, stripping ambient host secrets, rejecting
/// loader-injection env vars, capping output, and enforcing a hard wall-clock timeout.
pub async fn run_sandboxed_command(
    program: &str,
    args: &[String],
    profile: &SandboxProfile,
) -> Result<SandboxOutcome, SandboxError> {
    let (mut cmd, backend) = build_sandboxed_command(program, args, profile, false)?;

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
        signal: exit_signal(backend, &status),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
    })
}

/// [`run_sandboxed_command`] for long jobs: the same spawn (env cleared, same sandbox backend,
/// output caps and wall-clock timeout), plus a live line feed and cancellation.
///
/// - `on_output` gets each line of stdout and stderr as it arrives. A line ends at `\n` or `\r`
///   (empty lines are skipped) or after [`MAX_STREAM_LINE_BYTES`]. Invalid UTF-8 becomes U+FFFD,
///   ANSI CSI escape sequences are removed and every other control character except tab becomes
///   U+FFFD, so the text is safe to show. Per stream, only the first `max_output_bytes` bytes are
///   delivered (and kept in the outcome); the rest is read and dropped so the child never blocks,
///   and `truncated` is set.
/// - Setting `cancel` to `true` kills the child and its whole process group (Unix: the child is
///   started as a group leader) and returns [`StreamedOutcome::Cancelled`].
/// - The timeout also kills the process group and returns [`SandboxError::TimedOut`].
/// - The callback runs on the reader tasks, not on the task enforcing the timeout and cancel. A
///   slow callback only slows its reader (the child then waits on a full pipe); timeout and cancel
///   still fire, kill the group and abort the readers, and this function returns without waiting
///   for them. A callback that never returns pins a runtime worker thread until it does, so the
///   callback must not block (push into a buffer and return). On a current-thread runtime a
///   blocking callback stalls everything; use a multi-thread runtime.
pub async fn run_sandboxed_command_streaming(
    program: &str,
    args: &[String],
    profile: &SandboxProfile,
    on_output: OutputCallback,
    mut cancel: watch::Receiver<bool>,
) -> Result<StreamedOutcome, SandboxError> {
    let (mut cmd, backend) = build_sandboxed_command(program, args, profile, true)?;
    // Every process of this run inherits the tag file as its stdin (an empty file, so it reads
    // as `/dev/null` does); one that left the process group (`setsid()`) still holds it and is
    // found and killed when the run ends.
    // It lives in an owner-only folder no run can read, and the child gets it read-only, so it
    // is no channel between runs.
    let tag_file = prepare_run_tag_dir()?.join(format!("penta-run-{}", new_run_tag()));
    drop(
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tag_file)?,
    );
    let stdin = std::fs::File::open(&tag_file)?;
    let tag_file = std::fs::canonicalize(&tag_file).unwrap_or(tag_file);
    cmd.stdin(Stdio::from(stdin));

    let started = Instant::now();
    let group = GroupKill::new(None, Some(tag_file));
    let mut child = cmd.spawn()?;
    let group = GroupKill::new(child.id(), group.take_tag_file());
    let cap = profile.max_output_bytes;
    let out_task = tokio::spawn(read_streaming(
        child.stdout.take(),
        cap,
        OutputStream::Stdout,
        Arc::clone(&on_output),
    ));
    let err_task = tokio::spawn(read_streaming(
        child.stderr.take(),
        cap,
        OutputStream::Stderr,
        on_output,
    ));
    let aborts = [out_task.abort_handle(), err_task.abort_handle()];

    enum End {
        Done(std::io::Result<(std::process::ExitStatus, ReadResult, ReadResult)>),
        TimedOut,
        Cancelled,
    }

    let timeout = Duration::from_secs(profile.timeout_secs.max(1));
    let end = {
        let finished = async {
            let status = child.wait().await?;
            // The leader is gone; anything it left in its group is stopped now. A process that
            // escaped the group can still hold the pipes open, so the readers get a short grace
            // period and are then abandoned (their output so far is lost and `truncated` set).
            group.kill();
            match tokio::time::timeout(EXIT_GRACE, async {
                let out = join_reader(out_task).await?;
                let err = join_reader(err_task).await?;
                Ok::<_, std::io::Error>((out, err))
            })
            .await
            {
                Ok(res) => {
                    let (out, err) = res?;
                    Ok((status, out, err))
                }
                Err(_) => {
                    aborts.iter().for_each(tokio::task::AbortHandle::abort);
                    Ok((status, (Vec::new(), true), (Vec::new(), true)))
                }
            }
        };
        tokio::select! {
            res = finished => End::Done(res),
            () = tokio::time::sleep(timeout) => End::TimedOut,
            () = cancelled(&mut cancel) => End::Cancelled,
        }
    };

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    match end {
        End::Done(Ok((status, (stdout_bytes, out_trunc), (stderr_bytes, err_trunc)))) => {
            Ok(StreamedOutcome::Exited(SandboxOutcome {
                backend,
                exit_code: status.code().unwrap_or(-1),
                signal: exit_signal(backend, &status),
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
                truncated: out_trunc || err_trunc,
                duration_ms,
            }))
        }
        End::Done(Err(e)) => {
            group.kill();
            let _ = child.kill().await;
            aborts.iter().for_each(tokio::task::AbortHandle::abort);
            Err(SandboxError::Io(e))
        }
        End::TimedOut => {
            group.kill();
            let _ = child.kill().await;
            aborts.iter().for_each(tokio::task::AbortHandle::abort);
            Err(SandboxError::TimedOut(profile.timeout_secs))
        }
        End::Cancelled => {
            group.kill();
            let _ = child.kill().await;
            aborts.iter().for_each(tokio::task::AbortHandle::abort);
            Ok(StreamedOutcome::Cancelled { duration_ms })
        }
    }
}

type ReadResult = (Vec<u8>, bool);

async fn join_reader(
    task: tokio::task::JoinHandle<std::io::Result<ReadResult>>,
) -> std::io::Result<ReadResult> {
    task.await.map_err(std::io::Error::other)?
}

/// Resolves once `cancel` reads `true`. A dropped sender never cancels.
async fn cancelled(cancel: &mut watch::Receiver<bool>) {
    loop {
        if *cancel.borrow_and_update() {
            return;
        }
        if cancel.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

static RUN_TAG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn new_run_tag() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = RUN_TAG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{}-{nanos}-{seq}", std::process::id())
}

/// Kills what a streamed run started: its process group, then every process still holding
/// the run's tag file (its inherited stdin; one that called `setsid()` left the group but
/// still holds it), and removes the tag file. Runs once: on [`GroupKill::kill`] or on drop, so
/// a run whose future is dropped (the app closing, its runtime shut down) is stopped too, and
/// a later call never signals a group id that may have been reused since the leader was
/// reaped.
struct GroupKill {
    pid: Option<u32>,
    tag_file: Option<PathBuf>,
    killed: std::sync::atomic::AtomicBool,
}

impl GroupKill {
    fn new(pid: Option<u32>, tag_file: Option<PathBuf>) -> Self {
        Self {
            pid,
            tag_file,
            killed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Hand the tag file to a new guard (this one then neither kills nor removes it).
    fn take_tag_file(mut self) -> Option<PathBuf> {
        self.killed
            .store(true, std::sync::atomic::Ordering::Release);
        self.tag_file.take()
    }

    fn kill(&self) {
        if self.killed.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        #[cfg(unix)]
        if let Some(pid) = self
            .pid
            .and_then(|id| i32::try_from(id).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        if let Some(tag_file) = &self.tag_file {
            if self.pid.is_some() {
                kill_holders(tag_file);
            }
            let _ = std::fs::remove_file(tag_file);
        }
    }
}

impl Drop for GroupKill {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Kill every process holding `tag_file` open. A process that closed or replaced its stdin
/// (`daemon(3)` points it at `/dev/null`) is not found; under bwrap the PID namespace ends
/// every process of the run anyway.
fn kill_holders(tag_file: &Path) {
    #[cfg(unix)]
    {
        use rustix::process::{Pid, Signal, kill_process, kill_process_group};
        let own = std::process::id();
        // Stop every holder (a stopped process cannot fork) until a listing finds no new one,
        // then kill them all, with their process groups.
        let mut stopped: Vec<Pid> = Vec::new();
        for _ in 0..20 {
            let mut new = false;
            for pid in holders(tag_file).into_iter().filter(|p| *p != own) {
                let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
                    continue;
                };
                if !stopped.contains(&pid) {
                    let _ = kill_process(pid, Signal::STOP);
                    stopped.push(pid);
                    new = true;
                }
            }
            if !new {
                break;
            }
        }
        for pid in stopped {
            let _ = kill_process_group(pid, Signal::KILL);
            let _ = kill_process(pid, Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    let _ = tag_file;
}

/// The processes holding `path` open: `/proc/<pid>/fd` on Linux, `lsof` elsewhere.
#[cfg(unix)]
fn holders(path: &Path) -> Vec<u32> {
    if let Ok(procs) = std::fs::read_dir("/proc") {
        let mut out = Vec::new();
        for entry in procs.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            if fds
                .flatten()
                .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|t| t == path))
            {
                out.push(pid);
            }
        }
        return out;
    }
    let Ok(out) = std::process::Command::new("/usr/sbin/lsof")
        .arg("-t")
        .arg("--")
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

async fn read_streaming<R>(
    reader: Option<R>,
    cap: usize,
    stream: OutputStream,
    sink: OutputCallback,
) -> std::io::Result<ReadResult>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(mut r) = reader else {
        return Ok((Vec::new(), false));
    };
    let mut out = Vec::new();
    let mut pending = Vec::new();
    let mut truncated = false;
    let mut buf = [0_u8; 4096];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let take = n.min(cap.saturating_sub(out.len()));
        if take < n {
            truncated = true;
        }
        if take == 0 {
            continue;
        }
        out.extend_from_slice(&buf[..take]);
        pending.extend_from_slice(&buf[..take]);
        emit_lines(&mut pending, stream, &*sink, false);
    }
    emit_lines(&mut pending, stream, &*sink, true);
    Ok((out, truncated))
}

fn emit_lines(
    pending: &mut Vec<u8>,
    stream: OutputStream,
    sink: &(dyn Fn(OutputStream, &str) + Send + Sync),
    flush: bool,
) {
    let mut start = 0;
    for i in 0..pending.len() {
        if matches!(pending[i], b'\n' | b'\r') {
            if i > start {
                sink(stream, &clean_stream_line(&pending[start..i]));
            }
            start = i + 1;
        }
    }
    let rest = pending.len() - start;
    if rest > 0 && (flush || rest >= MAX_STREAM_LINE_BYTES) {
        sink(stream, &clean_stream_line(&pending[start..]));
        start = pending.len();
    }
    pending.drain(..start);
}

/// Lossy UTF-8, ANSI CSI sequences removed, other control characters (except tab) as U+FFFD.
#[must_use]
pub fn clean_stream_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for p in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&p) {
                    break;
                }
            }
            continue;
        }
        if (c.is_control() && c != '\t') || is_invisible_format_char(c) {
            out.push('\u{fffd}');
        } else {
            out.push(c);
        }
    }
    out
}

/// Bidi controls and zero-width characters: not `is_control`, yet they reorder or hide text.
#[must_use]
pub fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{061c}'
    )
}

/// The one place a sandboxed process is configured: env cleared, backend wrapper, working dir,
/// piped output, killed on drop. `own_group` starts the child as a process-group leader (Unix)
/// so cancel can reach everything it spawns.
fn build_sandboxed_command(
    program: &str,
    args: &[String],
    profile: &SandboxProfile,
    own_group: bool,
) -> Result<(Command, SandboxBackend), SandboxError> {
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
    let proxy_only = profile.allow_network && profile.proxy_only;
    if proxy_only && !proxy_only_enforced(backend) {
        return Err(SandboxError::ProxyOnlyUnavailable(
            proxy_only_unavailable_reason().to_string(),
        ));
    }

    let mut cmd = match backend {
        SandboxBackend::MacOsSeatbelt => {
            let sb = if profile.allow_network && profile.proxy_only {
                let home = std::env::var_os("HOME").map(PathBuf::from);
                render_macos_seatbelt_proxy_only_profile(
                    &canonical_wd,
                    profile.proxy_url.as_deref().and_then(loopback_proxy_port),
                    &profile.local_ports,
                    home.as_deref(),
                )
            } else {
                render_macos_seatbelt_profile(&canonical_wd, profile.allow_network)
            };
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let mut deny_read = profile.deny_read.clone();
            deny_read.push(run_tag_dir());
            let sb = sb
                + &seatbelt_read_rules(
                    &deny_read,
                    &profile.allow_read,
                    &canonical_wd,
                    home.as_deref(),
                );
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(sb).arg(program).args(args);
            c
        }
        SandboxBackend::LinuxBubblewrap => {
            let mut masked_dirs: Vec<PathBuf> = std::env::var_os("HOME")
                .map(|home| sensitive_credential_paths(&PathBuf::from(home)))
                .unwrap_or_default();
            #[cfg(unix)]
            masked_dirs.extend(linux_host_service_paths(rustix::process::getuid().as_raw()));
            masked_dirs.retain(|p| p.exists());
            let deny_read: Vec<PathBuf> = profile
                .deny_read
                .iter()
                .cloned()
                .chain(std::iter::once(run_tag_dir()))
                .filter(|p| p.is_dir())
                .collect();
            let route = if proxy_only {
                let missing = |what: &str| {
                    SandboxError::ProxyOnlyUnavailable(format!(
                        "a proxy-only tool on Linux needs {what}"
                    ))
                };
                let egress = profile
                    .egress
                    .as_ref()
                    .ok_or_else(|| missing("a per-job proxy socket and the relay helper"))?;
                Some((
                    egress
                        .host_socket
                        .as_deref()
                        .ok_or_else(|| missing("a per-job proxy socket"))?,
                    egress
                        .relay_helper
                        .as_deref()
                        .ok_or_else(|| missing("the relay helper"))?,
                ))
            } else {
                None
            };
            let bwrap_args = build_linux_bwrap_args_with_reads(
                &canonical_wd,
                profile.allow_network,
                &masked_dirs,
                &deny_read,
                &profile.allow_read,
                route.map(|(socket, _)| socket),
            );
            let mut c = Command::new("bwrap");
            c.args(&bwrap_args).arg("--");
            match route {
                Some((_, helper)) => c.args(egress_relay_argv(helper, program, args)),
                None => c.arg(program).args(args),
            };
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
    let proxy = effective_proxy_url(profile, backend);
    if let Some(proxy) = &proxy {
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            cmd.env(key, proxy);
        }
    }
    for (k, v) in &profile.env_allowlist {
        cmd.env(k, v);
    }
    if proxy_only && let Some(proxy) = &proxy {
        // Nothing the tool's own environment says may route around the proxy.
        for key in [
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
        ] {
            cmd.env(key, proxy);
        }
        for key in ["NO_PROXY", "no_proxy"] {
            cmd.env(key, "");
        }
    }

    cmd.current_dir(&canonical_wd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    if own_group {
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = own_group;
    Ok((cmd, backend))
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
    #[test]
    fn only_bubblewrap_reads_a_signal_from_the_exit_code() {
        use SandboxBackend::{LinuxBubblewrap, MacOsSeatbelt};
        assert_eq!(signal_of(LinuxBubblewrap, None, Some(139)), Some(11));
        assert_eq!(signal_of(LinuxBubblewrap, None, Some(1)), None);
        assert_eq!(signal_of(LinuxBubblewrap, None, Some(0)), None);
        assert_eq!(signal_of(MacOsSeatbelt, None, Some(139)), None);
        assert_eq!(signal_of(MacOsSeatbelt, Some(6), None), Some(6));
    }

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

    #[cfg(unix)]
    mod streaming {
        use super::*;
        use std::sync::Mutex;

        type Lines = Arc<Mutex<Vec<(OutputStream, String)>>>;

        fn sink() -> (Lines, OutputCallback) {
            let lines: Lines = Arc::new(Mutex::new(Vec::new()));
            let held = Arc::clone(&lines);
            let cb: OutputCallback = Arc::new(move |s, l: &str| {
                if let Ok(mut v) = held.lock() {
                    v.push((s, l.to_string()));
                }
            });
            (lines, cb)
        }

        fn profile(dir: &Path, timeout_secs: u64, cap: usize) -> SandboxProfile {
            SandboxProfile {
                working_dir: dir.to_path_buf(),
                allow_network: false,
                use_os_sandbox: false,
                proxy_url: None,
                timeout_secs,
                max_output_bytes: cap,
                env_allowlist: BTreeMap::new(),
                proxy_only: false,
                deny_read: Vec::new(),
                allow_read: Vec::new(),
                egress: None,
                local_ports: Vec::new(),
            }
        }

        fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "penta-stream-{label}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir)?;
            Ok(dir)
        }

        fn sh(script: &str) -> Vec<String> {
            vec!["-c".to_string(), script.to_string()]
        }

        #[tokio::test]
        async fn a_background_child_holding_the_pipes_does_not_keep_the_run_open()
        -> Result<(), Box<dyn std::error::Error>> {
            let dir = temp_dir("daemon")?;
            let marker = dir.join("still-running");
            let (lines, cb) = sink();
            let script = format!("(sleep 3; touch '{}') & echo started", marker.display());
            let (_tx, rx) = watch::channel(false);
            let started = Instant::now();
            let res = run_sandboxed_command_streaming(
                "/bin/sh",
                &sh(&script),
                &profile(&dir, 30, 4096),
                cb,
                rx,
            )
            .await?;
            assert!(
                matches!(res, StreamedOutcome::Exited(ref o) if o.exit_code == 0),
                "{res:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "{:?}",
                started.elapsed()
            );
            assert!(
                lines
                    .lock()
                    .map_err(|e| e.to_string())?
                    .iter()
                    .any(|(_, l)| l == "started")
            );
            tokio::time::sleep(Duration::from_millis(3500)).await;
            assert!(
                !marker.exists(),
                "the background child kept running after the run ended"
            );
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[test]
        fn bidi_and_zero_width_characters_are_replaced() {
            let line = clean_stream_line("ok\u{202e}gpj.exe\u{200b}".as_bytes());
            assert_eq!(line, "ok\u{fffd}gpj.exe\u{fffd}");
        }

        #[test]
        fn bubblewrap_proxy_only_has_an_empty_netns_and_only_the_proxy_socket()
        -> Result<(), &'static str> {
            let sock = Path::new("/home/u/.penta/run/job-1.sock");
            let args =
                build_linux_bwrap_args_with_reads(Path::new("/w"), true, &[], &[], &[], Some(sock));
            assert!(args.contains(&"--unshare-net".to_string()), "{args:?}");
            let bind = args
                .windows(3)
                .find(|w| w[0] == "--bind" && w[2] == EGRESS_SOCKET_IN_SANDBOX)
                .ok_or("socket bind")?;
            assert_eq!(bind[1], sock.display().to_string());
            // The mount point is created inside the per-run /tmp, after it is mounted.
            let tmp = args.iter().position(|a| a == "/tmp").ok_or("tmp")?;
            let at = args
                .iter()
                .position(|a| a == EGRESS_SOCKET_IN_SANDBOX)
                .ok_or("bind dest")?;
            assert!(tmp < at);
            // Host sockets are covered: `/run` first, and the folder the job sockets live in.
            let run = args.iter().position(|a| a == "/run").ok_or("run")?;
            assert_eq!(args[run - 1], "--tmpfs");
            // A folder beside the test binary: not under `/tmp` or `/run`, which are covered anyway.
            let socks = std::env::current_exe()
                .map_err(|_| "exe")?
                .parent()
                .ok_or("exe dir")?
                .join(format!("test-job-sockets-{}", std::process::id()));
            std::fs::create_dir_all(&socks).map_err(|_| "mkdir")?;
            let own = socks.join("j1-0.sock");
            let masked =
                build_linux_bwrap_args_with_reads(Path::new("/w"), true, &[], &[], &[], Some(&own));
            let shown = socks.display().to_string();
            let at = masked
                .iter()
                .position(|a| *a == shown)
                .ok_or("socket dir")?;
            assert_eq!(masked[at - 1], "--tmpfs", "{masked:?}");
            // ... after which only the job's own socket is bound in (resolved on the host).
            let bind = masked
                .iter()
                .position(|a| a == EGRESS_SOCKET_IN_SANDBOX)
                .ok_or("bind")?;
            assert_eq!(masked[bind - 1], own.display().to_string());
            // A file bound back in (the proxy's CA certificate) comes after the folder mask.
            let ca = socks.join("proxy-ca.pem");
            let with_ca = build_linux_bwrap_args_with_reads(
                Path::new("/w"),
                true,
                &[],
                &[],
                std::slice::from_ref(&ca),
                Some(&own),
            );
            let mask_at = with_ca.iter().position(|a| *a == shown).ok_or("mask")?;
            let ca_at = with_ca
                .iter()
                .rposition(|a| *a == ca.display().to_string())
                .ok_or("ca")?;
            assert!(mask_at < ca_at, "{with_ca:?}");
            assert_eq!(with_ca[ca_at - 2], "--ro-bind");
            // Host sockets elsewhere on the filesystem are covered: a few one by one, many by
            // their folder, none under a folder that is hidden anyway.
            let sockets: Vec<PathBuf> = (0..3)
                .map(|i| PathBuf::from(format!("/var/lib/svc/s{i}.sock")))
                .chain((0..9).map(|i| PathBuf::from(format!("/opt/many/m{i}.sock"))))
                .chain([PathBuf::from("/var/lib/svc/hidden/h.sock")])
                .collect();
            let args = socket_mask_args(
                &sockets,
                &[PathBuf::from("/var/lib/svc/hidden")],
                Path::new("/w"),
            );
            assert_eq!(args.iter().filter(|a| *a == "--tmpfs").count(), 1);
            assert!(args.contains(&"/opt/many".to_string()));
            assert!(args.windows(3).any(|w| w[0] == "--ro-bind"
                && w[1] == "/dev/null"
                && w[2] == "/var/lib/svc/s1.sock"));
            assert!(!args.iter().any(|a| a.ends_with("h.sock")));
            // Without a proxy socket and with network allowed there is no namespace.
            let open =
                build_linux_bwrap_args_with_reads(Path::new("/w"), true, &[], &[], &[], None);
            assert!(!open.contains(&"--unshare-net".to_string()));
            std::fs::remove_dir_all(&socks).ok();
            Ok(())
        }

        #[test]
        fn relay_runs_the_tool_through_the_helper_inside_the_namespace() {
            let argv = egress_relay_argv(
                Path::new("/opt/penta/penta"),
                "curl",
                &["-s".to_string(), "http://example.test/".to_string()],
            );
            assert_eq!(
                argv,
                [
                    "/opt/penta/penta",
                    "egress-relay",
                    "--listen",
                    &format!("127.0.0.1:{EGRESS_RELAY_PORT}"),
                    "--unix",
                    EGRESS_SOCKET_IN_SANDBOX,
                    "--",
                    "curl",
                    "-s",
                    "http://example.test/",
                ]
            );
        }

        #[test]
        fn proxy_url_inside_a_linux_sandbox_is_the_relay_port() {
            let mut p = SandboxProfile::for_workspace(
                PathBuf::from("/w"),
                Some("http://127.0.0.1:8788".into()),
            );
            p.proxy_only = true;
            assert_eq!(
                effective_proxy_url(&p, SandboxBackend::LinuxBubblewrap).as_deref(),
                Some("http://127.0.0.1:3128")
            );
            assert_eq!(
                effective_proxy_url(&p, SandboxBackend::MacOsSeatbelt).as_deref(),
                Some("http://127.0.0.1:8788")
            );
        }

        #[test]
        fn proxy_only_is_enforced_where_the_os_can_hold_the_tool() {
            assert!(proxy_only_enforced(SandboxBackend::MacOsSeatbelt));
            assert!(proxy_only_enforced(SandboxBackend::LinuxBubblewrap));
            assert!(!proxy_only_enforced(SandboxBackend::RestrictedSubprocess));
        }

        #[test]
        fn proxy_only_without_an_os_sandbox_is_refused_not_run_unconfined()
        -> Result<(), Box<dyn std::error::Error>> {
            let dir = temp_dir("no-sandbox")?;
            let mut p = profile(&dir, 5, 1024);
            p.allow_network = true;
            p.proxy_only = true;
            p.proxy_url = Some("http://127.0.0.1:8788".into());
            assert!(matches!(
                wrap_command("/bin/echo", &[], &p),
                Err(SandboxError::ProxyOnlyUnavailable(_))
            ));
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[cfg(target_os = "macos")]
        #[tokio::test]
        async fn verify_confinement_holds_under_seatbelt_and_fails_without_it()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let proxy = std::net::TcpListener::bind("127.0.0.1:0")?;
            let dir = temp_dir("verify")?;
            let mut prof = profile(&dir, 20, 4096);
            prof.use_os_sandbox = true;
            prof.allow_network = true;
            prof.proxy_only = true;
            prof.proxy_url = Some(format!("http://127.0.0.1:{}", proxy.local_addr()?.port()));
            let report = verify_confinement(&prof).await?;
            assert!(report.holds(), "{report:?}");
            // The same probe with no confinement reaches the decoy: the check catches it.
            let mut open = prof.clone();
            open.proxy_only = false;
            let unconfined = verify_confinement(&open).await?;
            assert!(!unconfined.proxy_only);
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[test]
        fn bubblewrap_gets_its_own_pid_namespace() {
            let args = build_linux_bwrap_args(Path::new("/w"), true, &[]);
            assert!(args.contains(&"--unshare-pid".to_string()), "{args:?}");
        }

        /// Argument list only: bwrap is not run here (no Linux host in this suite).
        #[test]
        fn bubblewrap_hides_host_services_and_ipc() {
            let masked = linux_host_service_paths(1000);
            let args = build_linux_bwrap_args(Path::new("/w"), true, &masked);
            assert!(args.contains(&"--unshare-ipc".to_string()), "{args:?}");
            for path in ["/run/user/1000", "/var/run/docker.sock", "/run/docker.sock"] {
                let pos = args.iter().position(|a| a == path);
                assert!(
                    pos.is_some_and(
                        |i| i >= 1 && (args[i - 1] == "--tmpfs" || args[i - 1] == "/dev/null")
                    ),
                    "{path} must be covered: {args:?}"
                );
            }
        }

        /// SecExec3 M2/M3: bwrap gives each run its own `/tmp`, hides the X11 cookie, and
        /// hides the denied folders before it binds the allowed ones and the working folder
        /// back (a later mount wins). Argument list only: not run on Linux here.
        #[test]
        fn bubblewrap_gives_a_private_tmp_and_hides_denied_reads() {
            let home = Path::new("/home/u");
            let masked = sensitive_credential_paths(home);
            assert!(masked.contains(&home.join(".Xauthority")), "{masked:?}");
            let args = build_linux_bwrap_args_with_reads(
                Path::new("/data/ws/runs/r"),
                true,
                &masked,
                &[PathBuf::from("/data/ws"), PathBuf::from("/home/u/.penta")],
                &[PathBuf::from("/data/ws/plugins/p")],
                None,
            );
            let at = |flag: &str, path: &str| {
                args.windows(2)
                    .position(|w| w[0] == flag && w[1] == path)
                    .unwrap_or_else(|| panic!("missing {flag} {path}: {args:?}"))
            };
            let tmp = at("--tmpfs", "/tmp");
            let ws = at("--tmpfs", "/data/ws");
            at("--tmpfs", "/home/u/.penta");
            let plugin = at("--ro-bind", "/data/ws/plugins/p");
            let wd = at("--bind", "/data/ws/runs/r");
            assert!(tmp < wd && ws < plugin && plugin < wd, "{args:?}");
            // SecExec4 K: with the home folder bound back, its credential stores are hidden
            // again after the bind.
            let args = build_linux_bwrap_args_with_reads(
                Path::new("/data/ws/runs/r"),
                true,
                &masked,
                &[PathBuf::from("/data/ws")],
                &[home.to_path_buf()],
                None,
            );
            let home_bind = args
                .windows(2)
                .position(|w| w[0] == "--ro-bind" && w[1] == "/home/u")
                .unwrap_or_else(|| panic!("home not bound: {args:?}"));
            let ssh_last = args
                .windows(2)
                .rposition(|w| w[0] == "--tmpfs" && w[1] == "/home/u/.ssh")
                .unwrap_or_else(|| panic!(".ssh not hidden: {args:?}"));
            assert!(
                ssh_last > home_bind,
                ".ssh must be hidden after the bind: {args:?}"
            );
        }

        /// Live on macOS (SecExec3 M2): a run cannot write the shared `/tmp`, cannot read a
        /// denied folder, and can read the allowed folder and its working folder inside it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn seatbelt_denies_shared_tmp_and_denied_reads()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let ws = temp_dir("reads")?;
            let plugin = ws.join("plugins/p");
            let wd = ws.join("runs/r");
            std::fs::create_dir_all(&plugin)?;
            std::fs::create_dir_all(&wd)?;
            std::fs::write(ws.join("store.db"), "secret")?;
            std::fs::write(plugin.join("tool.py"), "ok")?;
            std::fs::write(wd.join("input.txt"), "ok")?;
            let run = |program: &'static str, arg: String| {
                let mut prof = profile(&wd, 20, 4096);
                prof.use_os_sandbox = true;
                prof.deny_read = vec![ws.clone()];
                prof.allow_read = vec![plugin.clone()];
                async move {
                    let (_, cb) = sink();
                    let (_tx, rx) = watch::channel(false);
                    match run_sandboxed_command_streaming(program, &[arg], &prof, cb, rx).await {
                        Ok(StreamedOutcome::Exited(o)) => o.exit_code,
                        _ => -2,
                    }
                }
            };
            let shown = |p: PathBuf| p.display().to_string();
            assert_ne!(
                run("/bin/cat", shown(ws.join("store.db"))).await,
                0,
                "workspace data read"
            );
            assert_eq!(
                run("/bin/cat", shown(plugin.join("tool.py"))).await,
                0,
                "plugin folder"
            );
            assert_eq!(
                run("/bin/cat", shown(wd.join("input.txt"))).await,
                0,
                "working folder"
            );
            let shared = format!("/tmp/penta-shared-{}", std::process::id());
            assert_ne!(
                run("/usr/bin/touch", shared.clone()).await,
                0,
                "shared /tmp written"
            );
            assert!(!Path::new(&shared).exists());
            assert_eq!(
                run("/usr/bin/touch", shown(wd.join("t"))).await,
                0,
                "working folder write"
            );
            let _ = std::fs::remove_dir_all(&ws);
            Ok(())
        }

        /// Live on macOS (SecExec3 M2): the pasteboard service is denied, so `pbpaste` gets
        /// nothing from inside even when the clipboard holds text.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn seatbelt_denies_the_pasteboard() -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            use std::io::Write;
            let pb = |program: &str, input: Option<&[u8]>| -> std::io::Result<Vec<u8>> {
                let mut child = std::process::Command::new(program)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()?;
                if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
                    stdin.write_all(bytes)?;
                }
                Ok(child.wait_with_output()?.stdout)
            };
            // Put known text on the clipboard (restored afterwards), so the check means
            // something even when it was empty.
            let saved = pb("/usr/bin/pbpaste", None)?;
            let marker = format!("penta-pasteboard-probe-{}", std::process::id());
            pb("/usr/bin/pbcopy", Some(marker.as_bytes()))?;
            let outside = pb("/usr/bin/pbpaste", None)?;
            let dir = temp_dir("pasteboard")?;
            let mut prof = profile(&dir, 20, 4096);
            prof.use_os_sandbox = true;
            let (lines, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let outcome =
                run_sandboxed_command_streaming("/usr/bin/pbpaste", &[], &prof, cb, rx).await;
            pb("/usr/bin/pbcopy", Some(&saved))?;
            assert_eq!(
                outside,
                marker.as_bytes(),
                "the probe text did not reach the clipboard"
            );
            let printed = lines
                .lock()
                .map(|v| v.iter().any(|(_, l)| l.contains(&marker)))
                .unwrap_or(true);
            assert!(
                !printed,
                "pbpaste read the clipboard from inside the sandbox"
            );
            if let StreamedOutcome::Exited(o) = outcome? {
                assert!(!o.stdout.contains(&marker));
                assert_ne!(o.exit_code, 0, "pbpaste must fail inside the sandbox");
            }
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        /// Live on macOS (SecExec4 D): the run's tag file reaches the child read-only, so
        /// `echo x >&0` fails and the file stays empty, and the tag folder is owner-only and
        /// unreadable from inside a run.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_tag_file_is_no_channel_between_runs() -> Result<(), Box<dyn std::error::Error>>
        {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let dir = temp_dir("tagfile")?;
            let tags = run_tag_dir();
            let shown = tags.display().to_string();
            let script = format!(
                "echo x >&0 && echo wrote; ls '{shown}' >/dev/null 2>&1 && echo listed; exit 0"
            );
            let mut prof = profile(&dir, 20, 4096);
            prof.use_os_sandbox = true;
            let (_, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let StreamedOutcome::Exited(out) =
                run_sandboxed_command_streaming("/bin/sh", &sh(&script), &prof, cb, rx).await?
            else {
                return Err("the run did not exit".into());
            };
            assert!(
                !out.stdout.contains("wrote"),
                "the child wrote to its tag file"
            );
            assert!(
                !out.stdout.contains("listed"),
                "the tag folder is readable from a run"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&tags)?.permissions().mode() & 0o777,
                    0o700
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        /// Live on macOS (SecExec4 K): with the home folder itself allowed back (a workspace
        /// that is `$HOME`), the credential stores in it stay unreadable.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn an_allowed_folder_does_not_reopen_credential_stores()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
                return Ok(());
            };
            let dir = temp_dir("rebind")?;
            let mut checked = 0;
            for rel in [".netrc", ".ssh", "Library/Keychains"] {
                let path = home.join(rel);
                if !path.exists() {
                    continue;
                }
                let mut prof = profile(&dir, 20, 4096);
                prof.use_os_sandbox = true;
                prof.deny_read = vec![dir.join("elsewhere")];
                prof.allow_read = vec![home.clone()];
                let (_, cb) = sink();
                let (_tx, rx) = watch::channel(false);
                let args = vec![path.display().to_string()];
                let code =
                    match run_sandboxed_command_streaming("/bin/ls", &args, &prof, cb, rx).await? {
                        StreamedOutcome::Exited(o) => o.exit_code,
                        StreamedOutcome::Cancelled { .. } => -2,
                    };
                assert_ne!(
                    code,
                    0,
                    "{} readable with $HOME allowed back",
                    path.display()
                );
                checked += 1;
            }
            assert!(checked > 0, "no credential store present to check");
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        /// Live (SecExec4 J): a child that left the group and keeps forking is stopped, then
        /// killed with everything it forked.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn cancel_kills_a_child_that_keeps_forking() -> Result<(), Box<dyn std::error::Error>>
        {
            for os_sandbox in [false, true] {
                if os_sandbox && detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                    continue;
                }
                let dir = temp_dir("forker")?;
                let (_, cb) = sink();
                let (tx, rx) = watch::channel(false);
                let script = "/usr/bin/perl -e 'use POSIX; exit 0 if fork; POSIX::setsid(); \
                     while (1) { if (!fork) { open(my $f, \">>\", \"pids\"); print $f \"$$\\n\"; \
                     close $f; sleep 60; exit 0 } select(undef, undef, undef, 0.01) }' ; sleep 60";
                let run = tokio::spawn({
                    let mut p = profile(&dir, 120, 4096);
                    p.use_os_sandbox = os_sandbox;
                    async move {
                        run_sandboxed_command_streaming("/bin/sh", &sh(script), &p, cb, rx).await
                    }
                });
                let pids_file = dir.join("pids");
                for _ in 0..150 {
                    if std::fs::read_to_string(&pids_file).is_ok_and(|s| s.lines().count() > 5) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                tx.send(true)?;
                let _ = run.await??;
                tokio::time::sleep(Duration::from_millis(300)).await;
                let pids = std::fs::read_to_string(&pids_file)?;
                assert!(pids.lines().count() > 5, "the forker did not start");
                let survivors: Vec<&str> = pids.lines().filter(|p| alive(p)).collect();
                assert!(
                    survivors.is_empty(),
                    "forked children survived the cancel (sandbox {os_sandbox}): {survivors:?}"
                );
                let len = pids.len();
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(
                    std::fs::read_to_string(&pids_file)?.len(),
                    len,
                    "still forking"
                );
                let _ = std::fs::remove_dir_all(&dir);
            }
            Ok(())
        }

        /// Live (SecExec3 M4): a child that forked and called `setsid()` leaves the process
        /// group, but keeps the run tag, so cancelling the run still kills it. Checked without
        /// and (on macOS) with Seatbelt.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn cancel_kills_a_child_that_called_setsid() -> Result<(), Box<dyn std::error::Error>>
        {
            for os_sandbox in [false, true] {
                if os_sandbox && detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                    continue;
                }
                let dir = temp_dir("setsid")?;
                let (_, cb) = sink();
                let (tx, rx) = watch::channel(false);
                let script = "/usr/bin/perl -e 'use POSIX; exit 0 if fork; POSIX::setsid(); \
                     open(my $f, \">\", \"escaped.pid\"); print $f $$; close $f; sleep 60' ; sleep 60";
                let run = tokio::spawn({
                    let mut p = profile(&dir, 120, 4096);
                    p.use_os_sandbox = os_sandbox;
                    async move {
                        run_sandboxed_command_streaming("/bin/sh", &sh(script), &p, cb, rx).await
                    }
                });
                let pid_file = dir.join("escaped.pid");
                for _ in 0..150 {
                    if std::fs::read_to_string(&pid_file).is_ok_and(|s| s.trim().len() > 1) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let pid = std::fs::read_to_string(&pid_file)?.trim().to_string();
                assert!(alive(&pid), "the escaped child is not running");
                tx.send(true)?;
                let outcome = run.await??;
                assert!(matches!(outcome, StreamedOutcome::Cancelled { .. }));
                let mut gone = false;
                for _ in 0..100 {
                    if !alive(&pid) {
                        gone = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                assert!(
                    gone,
                    "setsid child {pid} survived the cancel (sandbox {os_sandbox})"
                );
                let _ = std::fs::remove_dir_all(&dir);
            }
            Ok(())
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn dropping_a_run_kills_its_process_group() -> Result<(), Box<dyn std::error::Error>>
        {
            let dir = temp_dir("drop")?;
            let (_, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let script = "sleep 60 & echo $! > grandchild.pid; wait";
            let run = tokio::spawn({
                let p = profile(&dir, 120, 4096);
                async move { run_sandboxed_command_streaming("/bin/sh", &sh(script), &p, cb, rx).await }
            });
            let pid_file = dir.join("grandchild.pid");
            for _ in 0..100 {
                if std::fs::read_to_string(&pid_file).is_ok_and(|s| s.trim().len() > 1) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let pid = std::fs::read_to_string(&pid_file)?.trim().to_string();
            assert!(alive(&pid));
            // Dropping the run's future (as a runtime shutting down does) must stop the group.
            run.abort();
            let _ = run.await;
            let mut gone = false;
            for _ in 0..100 {
                if !alive(&pid) {
                    gone = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                gone,
                "grandchild {pid} still running after the run was dropped"
            );
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        async fn seatbelt_exit_code(
            dir: &Path,
            program: &str,
            args: &[&str],
            allow_network: bool,
        ) -> Result<i32, Box<dyn std::error::Error>> {
            let mut prof = profile(dir, 20, 4096);
            prof.use_os_sandbox = true;
            prof.allow_network = allow_network;
            let (_, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
            Ok(
                match run_sandboxed_command_streaming(program, &args, &prof, cb, rx).await? {
                    StreamedOutcome::Exited(o) => o.exit_code,
                    StreamedOutcome::Cancelled { .. } => -2,
                },
            )
        }

        /// Live on macOS: `open https://…`, `osascript` and `launchctl` are refused at exec
        /// inside the sandbox (sandbox-exec exits 71 when it cannot exec), so no URL is opened
        /// and no app is started outside it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn seatbelt_blocks_open_and_launchservices() -> Result<(), Box<dyn std::error::Error>>
        {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let dir = temp_dir("open")?;
            let url = "https://penta-sandbox-test.invalid/";
            for network in [true, false] {
                let code = seatbelt_exit_code(&dir, "/usr/bin/open", &[url], network).await?;
                assert_eq!(code, 71, "open must not run (network {network})");
            }
            for program in ["/usr/bin/osascript", "/bin/launchctl"] {
                let code = seatbelt_exit_code(&dir, program, &["-e", "1"], true).await?;
                assert_eq!(code, 71, "{program} must not run");
            }
            // The control: an ordinary program still runs.
            assert_eq!(
                seatbelt_exit_code(&dir, "/usr/bin/true", &[], true).await?,
                0
            );
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        /// Live on macOS: a unix socket outside the sandbox (as `docker.sock` is) cannot be
        /// connected to, with the network allowed or not; the same command outside connects.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn seatbelt_denies_outbound_unix_sockets() -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let dir = temp_dir("unix")?;
            let sock = PathBuf::from(format!("/tmp/penta-us-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&sock);
            let listener = std::os::unix::net::UnixListener::bind(&sock)?;
            let path = sock.display().to_string();
            // curl exits 7 when it cannot connect; once connected it waits for a reply that
            // never comes and stops at --max-time (28).
            let curl = [
                "-s",
                "--max-time",
                "2",
                "--unix-socket",
                path.as_str(),
                "http://localhost/",
            ];
            for network in [true, false] {
                let code = seatbelt_exit_code(&dir, "/usr/bin/curl", &curl, network).await?;
                assert_eq!(
                    code, 7,
                    "the socket must be unreachable (network {network})"
                );
            }
            let mut plain = profile(&dir, 20, 4096);
            plain.use_os_sandbox = false;
            let args: Vec<String> = curl.iter().map(|a| (*a).to_string()).collect();
            let outcome = run_sandboxed_command("/usr/bin/curl", &args, &plain).await?;
            assert_ne!(
                outcome.exit_code, 7,
                "the control run outside the sandbox connects"
            );
            drop(listener);
            let _ = std::fs::remove_file(&sock);
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        /// Live on macOS: the added credential stores cannot be read from inside.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn seatbelt_denies_credential_stores() -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
                return Ok(());
            };
            let dir = temp_dir("creds")?;
            let mut checked = 0;
            for rel in [
                "Library/Keychains",
                "Library/Cookies",
                ".netrc",
                ".config/gh",
            ] {
                let path = home.join(rel);
                if !path.exists() {
                    continue;
                }
                let shown = path.display().to_string();
                let code = seatbelt_exit_code(&dir, "/bin/ls", &[shown.as_str()], true).await?;
                assert_ne!(code, 0, "{shown} must not be readable");
                checked += 1;
            }
            assert!(checked > 0, "no credential store present to check");
            // SecExec3 probes: a case variant of the name and a hard link to a denied file.
            let netrc = home.join(".netrc");
            if netrc.exists() {
                let upper = home.join(".NETRC").display().to_string();
                let code = seatbelt_exit_code(&dir, "/bin/cat", &[upper.as_str()], true).await?;
                assert_ne!(code, 0, "~/.NETRC must not be readable");
                let link = dir.join("hl");
                let (src, dst) = (netrc.display().to_string(), link.display().to_string());
                let code = seatbelt_exit_code(&dir, "/bin/ln", &[src.as_str(), dst.as_str()], true)
                    .await?;
                assert_ne!(code, 0, "a hard link to ~/.netrc must not be made");
                assert!(!link.exists());
            }
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[test]
        fn proxy_only_profile_allows_just_the_proxy_port() {
            assert_eq!(loopback_proxy_port("http://127.0.0.1:8788"), Some(8788));
            assert_eq!(loopback_proxy_port("http://localhost:8788/"), Some(8788));
            assert_eq!(loopback_proxy_port("http://10.0.0.1:8788"), None);
            assert_eq!(loopback_proxy_port("http://127.0.0.1"), None);
            let sb =
                render_macos_seatbelt_proxy_only_profile(Path::new("/w"), Some(8788), &[], None);
            assert!(sb.contains("(allow network-outbound (remote ip \"localhost:8788\"))"));
            assert!(!sb.contains("(allow network-outbound)\n"));
            let none = render_macos_seatbelt_proxy_only_profile(Path::new("/w"), None, &[], None);
            assert!(!none.contains("allow network"));
            let local = render_macos_seatbelt_proxy_only_profile(
                Path::new("/w"),
                Some(8788),
                &[8000],
                None,
            );
            assert!(local.contains("(allow network-bind (local ip \"localhost:8000\"))"));
            assert!(local.contains("(allow network-outbound (remote ip \"localhost:8000\"))"));
            assert!(!local.contains("localhost:*"));

            // The renderer holds the limits itself: no privileged port, at most four.
            let many = render_macos_seatbelt_proxy_only_profile(
                Path::new("/w"),
                Some(8788),
                &[22, 80, 2001, 2002, 2003, 2004, 2005],
                None,
            );
            assert!(!many.contains("localhost:22\"") && !many.contains("localhost:80\""));
            assert!(many.contains("localhost:2004\""));
            assert!(!many.contains("localhost:2005\""));
        }

        /// Live on macOS: under Seatbelt with `proxy_only`, the proxy port is reachable and
        /// another loopback port is not.
        #[cfg(target_os = "macos")]
        #[tokio::test]
        async fn seatbelt_proxy_only_blocks_other_ports() -> Result<(), Box<dyn std::error::Error>>
        {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let proxy = std::net::TcpListener::bind("127.0.0.1:0")?;
            let other = std::net::TcpListener::bind("127.0.0.1:0")?;
            let (pp, op) = (proxy.local_addr()?.port(), other.local_addr()?.port());
            let dir = temp_dir("proxy-only")?;
            let mut prof = profile(&dir, 20, 4096);
            prof.use_os_sandbox = true;
            prof.allow_network = true;
            prof.proxy_only = true;
            prof.proxy_url = Some(format!("http://127.0.0.1:{pp}"));
            let mut codes = Vec::new();
            for port in [pp, op] {
                let (_, cb) = sink();
                let (_tx, rx) = watch::channel(false);
                let args = vec![
                    "-z".to_string(),
                    "-w".to_string(),
                    "3".to_string(),
                    "127.0.0.1".to_string(),
                    port.to_string(),
                ];
                match run_sandboxed_command_streaming("/usr/bin/nc", &args, &prof, cb, rx).await? {
                    StreamedOutcome::Exited(o) => codes.push(o.exit_code),
                    StreamedOutcome::Cancelled { .. } => codes.push(-2),
                }
            }
            assert_eq!(codes[0], 0, "the proxy port must be reachable");
            assert_ne!(codes[1], 0, "another port must be blocked");
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        /// Live on macOS: a declared local port can be bound and reached under proxy-only
        /// Seatbelt, while an undeclared loopback port stays blocked.
        #[cfg(target_os = "macos")]
        #[tokio::test]
        async fn seatbelt_proxy_only_allows_a_declared_local_server_port()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let proxy = std::net::TcpListener::bind("127.0.0.1:0")?;
            let blocked = std::net::TcpListener::bind("127.0.0.1:0")?;
            let free = {
                let l = std::net::TcpListener::bind("127.0.0.1:0")?;
                l.local_addr()?.port()
            };
            let dir = temp_dir("local-port")?;
            let mut prof = profile(&dir, 30, 4096);
            prof.use_os_sandbox = true;
            prof.allow_network = true;
            prof.proxy_only = true;
            prof.proxy_url = Some(format!("http://127.0.0.1:{}", proxy.local_addr()?.port()));
            prof.local_ports = vec![free];
            let script = format!(
                "python3 -c \"import socket; s=socket.socket(); s.bind(('127.0.0.1',{free})); s.listen(1); socket.create_connection(('127.0.0.1',{free}),3); print('local-ok')\""
            );
            let (lines, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let out =
                run_sandboxed_command_streaming("/bin/sh", &sh(&script), &prof, cb, rx).await?;
            assert!(
                matches!(out, StreamedOutcome::Exited(ref o) if o.exit_code == 0),
                "{out:?}"
            );
            assert!(
                lines
                    .lock()
                    .map(|l| l.iter().any(|(_, x)| x.contains("local-ok")))
                    .unwrap_or(false)
            );
            let (_, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let args = vec![
                "-z".to_string(),
                "-w".to_string(),
                "3".to_string(),
                "127.0.0.1".to_string(),
                blocked.local_addr()?.port().to_string(),
            ];
            match run_sandboxed_command_streaming("/usr/bin/nc", &args, &prof, cb, rx).await? {
                StreamedOutcome::Exited(o) => assert_ne!(o.exit_code, 0),
                StreamedOutcome::Cancelled { .. } => panic!("cancelled"),
            }
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        fn alive(pid: &str) -> bool {
            std::process::Command::new("/bin/kill")
                .args(["-0", pid])
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn cancel_kills_the_whole_process_group() -> Result<(), Box<dyn std::error::Error>> {
            let dir = temp_dir("cancel")?;
            let (lines, cb) = sink();
            let (tx, rx) = watch::channel(false);
            let script = "sleep 60 & echo $! > grandchild.pid; echo started; wait";
            let run = tokio::spawn({
                let p = profile(&dir, 120, 4096);
                async move { run_sandboxed_command_streaming("/bin/sh", &sh(script), &p, cb, rx).await }
            });
            let pid_file = dir.join("grandchild.pid");
            for _ in 0..100 {
                if std::fs::read_to_string(&pid_file).is_ok_and(|s| s.trim().len() > 1) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let pid = std::fs::read_to_string(&pid_file)?.trim().to_string();
            assert!(alive(&pid));
            tx.send(true)?;
            let outcome = run.await??;
            assert!(matches!(outcome, StreamedOutcome::Cancelled { .. }));
            let mut gone = false;
            for _ in 0..100 {
                if !alive(&pid) {
                    gone = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(gone, "grandchild {pid} still running after cancel");
            assert!(
                lines
                    .lock()
                    .map_err(|_| "poisoned")?
                    .iter()
                    .any(|(_, l)| l == "started")
            );
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn output_past_the_cap_is_dropped_and_reported()
        -> Result<(), Box<dyn std::error::Error>> {
            let dir = temp_dir("cap")?;
            let (lines, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let script = "i=0; while [ $i -lt 2000 ]; do echo 0123456789; i=$((i+1)); done";
            let outcome = run_sandboxed_command_streaming(
                "/bin/sh",
                &sh(script),
                &profile(&dir, 30, 100),
                cb,
                rx,
            )
            .await?;
            let StreamedOutcome::Exited(out) = outcome else {
                return Err("expected exit".into());
            };
            assert!(out.truncated);
            assert!(out.stdout.len() <= 100);
            let delivered: usize = lines
                .lock()
                .map_err(|_| "poisoned")?
                .iter()
                .map(|(_, l)| l.len())
                .sum();
            assert!(
                delivered <= 100,
                "callback got {delivered} bytes past a 100 byte cap"
            );
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn control_characters_and_invalid_utf8_are_cleaned()
        -> Result<(), Box<dyn std::error::Error>> {
            let dir = temp_dir("ctl")?;
            let (lines, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let script = r"printf '\033[31mred\033[0m\007bell\377\376 ok\n' ; printf 'err\033]0;title\007\n' >&2";
            let outcome = run_sandboxed_command_streaming(
                "/bin/sh",
                &sh(script),
                &profile(&dir, 30, 4096),
                cb,
                rx,
            )
            .await?;
            assert!(matches!(outcome, StreamedOutcome::Exited(_)));
            let got = lines.lock().map_err(|_| "poisoned")?.clone();
            let out = got
                .iter()
                .find(|(s, _)| *s == OutputStream::Stdout)
                .ok_or("no stdout line")?;
            assert!(out.1.starts_with("red"), "{:?}", out.1);
            assert!(out.1.contains("bell"));
            assert!(out.1.contains('\u{fffd}'));
            let err = got
                .iter()
                .find(|(s, _)| *s == OutputStream::Stderr)
                .ok_or("no stderr line")?;
            for (_, l) in &got {
                assert!(!l.chars().any(|c| c.is_control() && c != '\t'), "{l:?}");
            }
            assert!(err.1.starts_with("err"));
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn timeout_still_fires_while_streaming() -> Result<(), Box<dyn std::error::Error>> {
            let dir = temp_dir("timeout")?;
            let (lines, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let started = Instant::now();
            let res = run_sandboxed_command_streaming(
                "/bin/sh",
                &sh("while true; do echo tick; sleep 0.05; done"),
                &profile(&dir, 1, 1 << 20),
                cb,
                rx,
            )
            .await;
            assert!(matches!(res, Err(SandboxError::TimedOut(1))), "{res:?}");
            assert!(started.elapsed() < Duration::from_secs(5));
            assert!(!lines.lock().map_err(|_| "poisoned")?.is_empty());
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }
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

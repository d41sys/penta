//! Cross-OS process sandbox runner for untrusted Tier-1 plugin binaries and helper tools.
//!
//! - Clears all ambient host secrets (`env_clear`) before spawning.
//! - Applies OS-native sandboxing where available (macOS Seatbelt `sandbox-exec`, Linux `bwrap`),
//!   with explicit backend reporting and strict timeout + bounded stdout/stderr caps on all OSes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;

use crate::stop::{WorkKind, watch_group};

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
    #[error(
        "this command must be confined by an OS sandbox and this machine has none \
         (sandbox-exec on macOS, bwrap on Linux); run it in a container instead"
    )]
    ConfinementUnavailable,
    #[error(
        "the run was not started: Penta could not prepare its folder {} ({source}). \
         Check that the folder and the ones above it are yours", .folder.display()
    )]
    RunTags {
        folder: PathBuf,
        source: std::io::Error,
    },
    #[error("{0}")]
    Stopped(#[from] crate::stop::Stopped),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
    MacOsSeatbelt,
    LinuxBubblewrap,
    RestrictedSubprocess,
}

/// What an OS sandbox can hold a process to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfinementCapability {
    /// Writes only inside the working directory and temporary folders.
    WriteConfinement,
    /// Credential files and Penta's own data cannot be read.
    ReadDenial,
    /// No network at all.
    NetworkDeny,
    /// No network but one loopback proxy port.
    ProxyOnlyNetwork,
}

impl SandboxBackend {
    /// The platform confinement matrix:
    ///
    /// | capability        | macOS Seatbelt | Linux bwrap | restricted subprocess |
    /// |-------------------|----------------|-------------|-----------------------|
    /// | write confinement | yes            | yes         | no                    |
    /// | read denial       | yes            | yes         | no                    |
    /// | network deny      | yes            | yes         | no                    |
    /// | proxy-only        | yes            | no          | no                    |
    ///
    /// A restricted subprocess (Windows, or Linux without bwrap) has a cleared environment
    /// and nothing else, so a command that asks for the OS sandbox is refused there
    /// ([`SandboxError::ConfinementUnavailable`]). Containers are the isolated alternative.
    #[must_use]
    pub const fn enforces(self, capability: ConfinementCapability) -> bool {
        match self {
            Self::MacOsSeatbelt => true,
            Self::LinuxBubblewrap => !matches!(capability, ConfinementCapability::ProxyOnlyNetwork),
            Self::RestrictedSubprocess => false,
        }
    }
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
    /// Folders that stay readable (the plugin's own folder). Where they nest with
    /// [`Self::deny_read`], the inner folder's rule holds.
    #[serde(default)]
    pub allow_read: Vec<PathBuf>,
    /// Let the process use System V semaphores, which Seatbelt denies otherwise: a program
    /// packed with PyInstaller (capa, opengrep) does not start without them. They are shared
    /// with every other process of the user, so only a downloaded plugin program gets them.
    #[serde(default)]
    pub sysv_semaphores: bool,
}

/// Whether `backend` can hold a process to the proxy port when [`SandboxProfile::proxy_only`]
/// is set. Only Seatbelt can; bubblewrap can only cut the network off entirely.
#[must_use]
pub fn proxy_only_enforced(backend: SandboxBackend) -> bool {
    backend.enforces(ConfinementCapability::ProxyOnlyNetwork)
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
            sysv_semaphores: false,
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
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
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

/// [`render_macos_seatbelt_profile_with_home`] whose only network access is outbound to
/// `localhost:<proxy_port>`; `None` denies all network access.
#[must_use]
pub fn render_macos_seatbelt_proxy_only_profile(
    working_dir: &Path,
    proxy_port: Option<u16>,
    home_dir: Option<&Path>,
) -> String {
    let net_rule = match proxy_port {
        Some(port) => {
            format!("(deny network*)\n(allow network-outbound (remote ip \"localhost:{port}\"))\n")
        }
        None => "(deny network*)\n".to_string(),
    };
    seatbelt_profile(working_dir, &net_rule, home_dir)
}

fn seatbelt_profile(working_dir: &Path, net_rule: &str, home_dir: Option<&Path>) -> String {
    let escaped_wd = escape_seatbelt_string(working_dir);
    let deny_rules = credential_deny_rules(&home_dir.map_or_else(Vec::new, |home| {
        names_beside(&sensitive_credential_paths(home), home)
    }));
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

/// The Seatbelt rule denying reads of the credential stores: by name under any home, and
/// `names`, those of the current home.
fn credential_deny_rules(names: &[impl AsRef<Path>]) -> String {
    let extra = credential_extra_regex();
    let mut deny_rules = format!(
        "(deny file-read* file-read-metadata\n\
         \x20\x20(regex #\"^/Users/[^/]+/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n\
         \x20\x20(regex #\"^/home/[^/]+/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n\
         \x20\x20(regex #\"^/(private/)?var/root/\\.(ssh|aws|kube|gnupg|docker)(/|$)\")\n\
         \x20\x20(regex #\"^/(Users|home)/[^/]+/({extra})(/|$)\")\n"
    );
    for name in names {
        let esc = escape_seatbelt_string(name.as_ref());
        deny_rules.push_str(&format!("  (subpath \"{esc}\")\n"));
    }
    deny_rules.push_str(")\n");
    deny_rules
}

/// The credential stores of `home` by every name, with what the links inside them lead to (GNU
/// Stow keeps `~/.ssh/id_ed25519` in `~/dotfiles`).
fn credential_names(home: &Path) -> Vec<PathBuf> {
    let stores = sensitive_credential_paths(home);
    // Apps keep the stores in `Library`; looking into some makes macOS ask for permission.
    let library = home.join("Library");
    // Nor into a store that is a link to, say, `/`: its links are no credentials.
    let inside = |store: &&PathBuf| {
        !store.starts_with(&library)
            && std::fs::canonicalize(store).is_ok_and(|real| !holds(&real, home))
    };
    let links: Vec<PathBuf> = (stores.iter().filter(inside))
        .flat_map(|store| links_inside(store))
        .collect();
    let mut names = names_beside(&stores, home);
    names.extend(names_beside(&links, home));
    names
}

/// [`with_real_names`] without the folders a link leads to that hold the home folder: denying
/// one would leave the run nothing to work with.
fn names_beside(paths: &[PathBuf], home: &Path) -> Vec<PathBuf> {
    let mut names = with_real_names(paths);
    names.retain(|name| paths.contains(name) || !holds(name, home));
    names
}

/// Whether the home folder is `folder` or lies in it.
fn holds(folder: &Path, home: &Path) -> bool {
    home.starts_with(folder)
        || std::fs::canonicalize(home).is_ok_and(|home| home.starts_with(folder))
}

/// The links in `folder` and in the folders right inside it, of the first entries of each.
fn links_inside(folder: &Path) -> Vec<PathBuf> {
    const MAX_ENTRIES: usize = 1000;
    let list = |at: &Path| std::fs::read_dir(at).into_iter().flatten().flatten();
    let is = |entry: &std::fs::DirEntry, kind: fn(&std::fs::FileType) -> bool| {
        entry.file_type().is_ok_and(|t| kind(&t))
    };
    let top: Vec<_> = list(folder).take(MAX_ENTRIES).collect();
    let below: Vec<_> = (top.iter().filter(|e| is(e, std::fs::FileType::is_dir)))
        .flat_map(|e| list(&e.path()))
        .take(MAX_ENTRIES)
        .collect();
    top.into_iter()
        .chain(below)
        .filter(|e| is(e, std::fs::FileType::is_symlink))
        .map(|e| e.path())
        .collect()
}

/// Penta's own folder, moved by `PENTA_HOME` or not. No run reads it, except a working or
/// allowed folder inside it.
fn penta_folders(home: Option<&Path>) -> Vec<PathBuf> {
    let usual = home.map(|home| home.join(".penta"));
    let moved = os::penta_home().filter(|dir| Some(dir) != usual.as_ref());
    usual.into_iter().chain(moved).collect()
}

/// Seatbelt rules that keep the `denied` paths under the names the read rules know: no run
/// writes in one or moves it, and none moves a folder above one or has APFS clone it. A clone
/// takes all that is inside and only the folder's own name is checked.
fn seatbelt_keep_rules(denied: &[PathBuf], working_dir: &Path) -> String {
    let above: BTreeSet<&Path> = denied.iter().flat_map(|p| p.ancestors().skip(1)).collect();
    let list = |matcher: &str, paths: &mut dyn Iterator<Item = &Path>| -> String {
        paths
            .map(|p| format!(" ({matcher} \"{}\")", escape_seatbelt_string(p)))
            .collect()
    };
    let shut = list(
        "subpath",
        &mut (denied.iter().map(PathBuf::as_path)).filter(|p| !working_dir.starts_with(p)),
    );
    let above = list("literal", &mut above.into_iter());
    let mut rules = String::new();
    // A rule without a path would hold for every path.
    if !shut.is_empty() {
        rules.push_str(&format!("(deny file-write*{shut})\n"));
    }
    if !above.is_empty() {
        rules.push_str(&format!("(deny file-write-unlink file-clone{above})\n"));
    }
    rules
}

/// As many links as macOS follows in one path.
const MAX_LINKS: u8 = 32;

/// Each path as given and, where links lead to it, as the kernel names it and each link on the
/// way: Seatbelt matches the kernel's name alone. What does not exist yet is named through the
/// links and folders on the way to it that do, or a rule for it would match nothing once it is
/// made. Not what lies in `/dev`: a history file is often a link to `/dev/null`, which every
/// run needs.
fn with_real_names(paths: &[PathBuf]) -> Vec<PathBuf> {
    fn real(path: &Path, links: u8) -> Vec<PathBuf> {
        let Some(folder) = path.parent() else {
            return vec![path.to_path_buf()];
        };
        let target = std::fs::read_link(path).ok().filter(|_| links > 0);
        if target.is_none()
            && let Ok(real) = std::fs::canonicalize(path)
        {
            return vec![real];
        }
        let mut names = real(folder, links);
        for name in &mut names {
            match path.file_name() {
                Some(last) => name.push(last),
                // `..` after a folder that is not there yet.
                None => {
                    name.pop();
                }
            }
        }
        if let Some(target) = target {
            names.extend(real(&folder.join(target), links - 1));
        }
        names
    }
    paths
        .iter()
        .flat_map(|p| {
            let mut real = real(p, MAX_LINKS);
            real.retain(|name| name != p && !name.starts_with("/dev"));
            std::iter::once(p.clone()).chain(real)
        })
        .collect()
}

/// Seatbelt rules appended after a profile: `deny` folders become unreadable, `allow` folders
/// and the working folder stay readable, and where they nest the inner folder's rule holds
/// (`~/.penta` stays unreadable when the workspace is the home folder). Then the credential
/// stores are denied again, so an allowed folder that holds one does not make it readable. Of a
/// store around the working folder, as a link may make it, only that folder is readable. The
/// denied folders above an allowed one can be looked at but not listed: `realpath`, which
/// Python and pip start with, asks for each.
fn seatbelt_read_rules(
    deny: &[PathBuf],
    allow: &[PathBuf],
    working_dir: &Path,
    credentials: &[PathBuf],
) -> String {
    fn rules<'a>(matcher: &str, paths: impl IntoIterator<Item = &'a Path>) -> String {
        paths
            .into_iter()
            .map(|p| format!(" ({matcher} \"{}\")", escape_seatbelt_string(p)))
            .collect()
    }
    let (around, credentials): (Vec<&PathBuf>, Vec<&PathBuf>) = (credentials.iter())
        .partition(|store| working_dir != store.as_path() && working_dir.starts_with(store));
    let mut denied = with_real_names(deny);
    denied.extend(around.iter().copied().cloned());
    let mut allowed = allow.to_vec();
    allowed.push(working_dir.to_path_buf());
    let mut allowed = with_real_names(&allowed);
    allowed.retain(|path| !around.contains(&path));
    let above: BTreeSet<&Path> = allowed
        .iter()
        .flat_map(|p| p.ancestors().skip(1))
        .filter(|p| denied.iter().any(|d| p.starts_with(d)))
        .collect();
    let above = if above.is_empty() {
        String::new()
    } else {
        format!("(allow file-read-metadata{})\n", rules("literal", above))
    };
    // A later rule wins, so outer folders come first; for the same folder, allow wins.
    let mut ordered: Vec<(&Path, bool)> = (denied.iter().map(|p| (p.as_path(), false)))
        .chain(allowed.iter().map(|p| (p.as_path(), true)))
        .collect();
    ordered.sort_by_key(|(path, readable)| (path.components().count(), *readable));
    let nested: String = ordered
        .into_iter()
        .map(|(path, readable)| {
            let verb = if readable { "allow" } else { "deny" };
            // Both named: a rule for `file-read*` does not undo one for `file-read-metadata`.
            let path = rules("subpath", [path]);
            format!("({verb} file-read* file-read-metadata{path})\n")
        })
        .collect();
    format!("{nested}{above}{}", credential_deny_rules(&credentials))
}

/// The owner-only folder holding the run tag files (`~/.penta/run-tags`), which no run can
/// read: it is denied to every OS-sandboxed run.
fn run_tag_dir() -> PathBuf {
    os::penta_home().map_or_else(
        || std::env::temp_dir().join("penta-run-tags"),
        |dir| dir.join("run-tags"),
    )
}

/// Create [`run_tag_dir`] owner-only (0700), tightening it if it already exists.
fn prepare_run_tag_dir() -> Result<PathBuf, SandboxError> {
    let folder = run_tag_dir();
    let made = std::fs::create_dir_all(&folder);
    #[cfg(unix)]
    let made = made.and_then(|()| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))
    });
    match made {
        Ok(()) => Ok(folder),
        Err(source) => Err(SandboxError::RunTags { folder, source }),
    }
}

/// Build Linux `bwrap` arguments isolating writes to `working_dir` and masking `masked_dirs` via `--tmpfs`.
#[must_use]
pub fn build_linux_bwrap_args(
    working_dir: &Path,
    allow_network: bool,
    masked_dirs: &[PathBuf],
) -> Vec<String> {
    build_linux_bwrap_args_with_reads(working_dir, allow_network, masked_dirs, &[], &[])
}

/// [`build_linux_bwrap_args`] that also hides the `deny_read` folders (an empty tmpfs) and
/// binds the `allow_read` folders back read-only. Where they nest, the inner folder's rule
/// holds, as in the Seatbelt profile.
#[must_use]
pub fn build_linux_bwrap_args_with_reads(
    working_dir: &Path,
    allow_network: bool,
    masked_dirs: &[PathBuf],
    deny_read: &[PathBuf],
    allow_read: &[PathBuf],
) -> Vec<String> {
    /// A folder is covered with an empty tmpfs; a file or socket that exists is covered with
    /// `/dev/null` (a tmpfs cannot be mounted on a non-folder).
    fn hide(args: &mut Vec<String>, path: &Path) {
        let shown = path.display().to_string();
        if path.exists() && !path.is_dir() {
            args.extend(["--ro-bind".to_string(), "/dev/null".to_string(), shown]);
        } else {
            args.extend(["--tmpfs".to_string(), shown]);
        }
    }
    // Paths are compared and mounted by their real names: a home folder behind a symlink would
    // otherwise sort and match wrongly against the resolved workspace.
    let real = |list: &[PathBuf]| -> Vec<PathBuf> {
        list.iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .collect()
    };
    let masked_dirs = real(masked_dirs);
    let (deny_read, allow_read) = (real(deny_read), real(allow_read));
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
    // A credential folder holding the working folder is left alone.
    for path in &masked_dirs {
        if !working_dir.starts_with(path) {
            hide(&mut bwrap_args, path);
        }
    }
    // A later mount wins, so outer folders come first; for the same folder, the bind wins.
    let mut ordered: Vec<(&Path, Option<&str>)> = (deny_read.iter().map(|p| (p.as_path(), None)))
        .chain(allow_read.iter().map(|p| (p.as_path(), Some("--ro-bind"))))
        .chain(std::iter::once((working_dir, Some("--bind"))))
        .collect();
    ordered.sort_by_key(|(path, bind)| (path.components().count(), bind.is_some()));
    for (path, bind) in ordered {
        match bind {
            Some(flag) => {
                let shown = path.display().to_string();
                bwrap_args.extend([flag.to_string(), shown.clone(), shown]);
            }
            None => hide(&mut bwrap_args, path),
        }
    }
    bwrap_args.extend([
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
    ]);
    // A credential path inside a folder bound back (a workspace that is the home folder) is
    // hidden again: the later mount wins.
    for path in &masked_dirs {
        let rebound = allow_read.iter().any(|a| path.starts_with(a) && path != a)
            || (path.starts_with(working_dir) && path != working_dir);
        if rebound {
            hide(&mut bwrap_args, path);
        }
    }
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
    let (mut cmd, backend) = build_sandboxed_command(program, args, profile, true)?;

    let started = Instant::now();
    let mut child = cmd.spawn()?;
    let mut watch = watch_group(child.id(), WorkKind::Command);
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
            watch.end();
            let _ = child.kill().await;
            return Err(SandboxError::TimedOut(profile.timeout_secs));
        }
    };
    watch.end();
    if watch.is_stopped() {
        return Err(crate::stop::Stopped.into());
    }

    Ok(SandboxOutcome {
        backend,
        exit_code: status.code().unwrap_or(-1),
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
    let mut watch = watch_group(child.id(), WorkKind::Command);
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
            watch.end();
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
    // A stop ended it, whether or not it has been seen to leave yet.
    let end = if watch.is_stopped() {
        End::Cancelled
    } else {
        end
    };
    match end {
        End::Done(Ok((status, (stdout_bytes, out_trunc), (stderr_bytes, err_trunc)))) => {
            Ok(StreamedOutcome::Exited(SandboxOutcome {
                backend,
                exit_code: status.code().unwrap_or(-1),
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
            watch.end();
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
    let mut prev = None;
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
        let hides = is_invisible_format_char(c)
            && !is_presentation_selector(prev, c, chars.peek().copied());
        if (c.is_control() && c != '\t') || hides {
            out.push('\u{fffd}');
        } else {
            out.push(c);
        }
        prev = Some(c);
    }
    out
}

/// A character that is not drawn, or that reorders what is: every Unicode
/// `Default_Ignorable_Code_Point` and `Bidi_Control`, and the interlinear annotation controls.
/// Not `is_control`, yet each can hide text or carry it.
#[must_use]
pub const fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Whether `c`, between `prev` and `next`, is the invisible selector saying how the emoji,
/// symbol or keycap before it is drawn: the one invisible character ordinary output holds.
#[must_use]
pub const fn is_presentation_selector(prev: Option<char>, c: char, next: Option<char>) -> bool {
    matches!(c, '\u{fe0e}' | '\u{fe0f}')
        && match prev {
            Some('0'..='9' | '#' | '*') => matches!(next, Some('\u{20e3}')),
            Some(p) => matches!(
                p,
                '\u{a9}'
                    | '\u{ae}'
                    | '\u{203c}'
                    | '\u{2049}'
                    | '\u{2100}'..='\u{2bff}'
                    | '\u{3030}'
                    | '\u{303d}'
                    | '\u{3297}'
                    | '\u{3299}'
                    | '\u{1f000}'..='\u{1faff}'
            ),
            None => false,
        }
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
    let backend = detect_sandbox_backend(profile.use_os_sandbox);
    build_command_on(backend, program, args, profile, own_group)
}

fn build_command_on(
    backend: SandboxBackend,
    program: &str,
    args: &[String],
    profile: &SandboxProfile,
    own_group: bool,
) -> Result<(Command, SandboxBackend), SandboxError> {
    if profile.use_os_sandbox && backend == SandboxBackend::RestrictedSubprocess {
        return Err(SandboxError::ConfinementUnavailable);
    }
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

    // Made before the rules are: bwrap can only cover a folder that exists.
    let tags = match backend {
        SandboxBackend::RestrictedSubprocess => None,
        _ => Some(prepare_run_tag_dir()?),
    };

    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from);
    let mut deny_read = profile.deny_read.clone();
    deny_read.extend(penta_folders(home.as_deref()));

    let mut cmd = match backend {
        SandboxBackend::MacOsSeatbelt => {
            let sb = if profile.allow_network && profile.proxy_only {
                render_macos_seatbelt_proxy_only_profile(
                    &canonical_wd,
                    profile.proxy_url.as_deref().and_then(loopback_proxy_port),
                    home.as_deref(),
                )
            } else {
                render_macos_seatbelt_profile_with_home(
                    &canonical_wd,
                    profile.allow_network,
                    home.as_deref(),
                )
            };
            let mut denied = home.as_deref().map_or_else(Vec::new, credential_names);
            let mut sb =
                sb + &seatbelt_read_rules(&deny_read, &profile.allow_read, &canonical_wd, &denied);
            // The last word on reading: no allowed folder opens the run tags again.
            let tags = with_real_names(tags.as_slice());
            for dir in &tags {
                let dir = escape_seatbelt_string(dir);
                sb.push_str(&format!("(deny file-read* (subpath \"{dir}\"))\n"));
            }
            // In a store that is the working folder nothing is written: a key moved deeper would be
            // readable to a run that works there.
            if denied.contains(&canonical_wd) {
                let dir = escape_seatbelt_string(&canonical_wd);
                sb.push_str(&format!("(deny file-write* (subpath \"{dir}\"))\n"));
            }
            denied.extend(with_real_names(&deny_read));
            denied.extend(tags);
            sb.push_str(&seatbelt_keep_rules(&denied, &canonical_wd));
            if profile.sysv_semaphores {
                sb.push_str("(allow ipc-sysv-sem)\n");
            }
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(sb).arg(program).args(args);
            c
        }
        SandboxBackend::LinuxBubblewrap => {
            let names = home.as_deref().map_or_else(Vec::new, credential_names);
            // Each once, by its real name, a folder before what lies in it.
            let real: BTreeSet<PathBuf> = (names.iter())
                .filter_map(|name| std::fs::canonicalize(name).ok())
                .collect();
            let mut masked_dirs: Vec<PathBuf> = real.into_iter().collect();
            #[cfg(unix)]
            masked_dirs.extend(linux_host_service_paths(rustix::process::getuid().as_raw()));
            masked_dirs.retain(|p| p.exists());
            let deny_read: Vec<PathBuf> = deny_read
                .into_iter()
                .chain(tags)
                .filter(|p| p.is_dir())
                .collect();
            let bwrap_args = build_linux_bwrap_args_with_reads(
                &canonical_wd,
                profile.allow_network,
                &masked_dirs,
                &deny_read,
                &profile.allow_read,
            );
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
    use super::*;

    #[test]
    fn a_command_needing_confinement_is_refused_without_an_os_sandbox() {
        let profile = SandboxProfile::for_workspace(std::env::temp_dir(), None);
        assert!(profile.use_os_sandbox);
        let restricted = SandboxBackend::RestrictedSubprocess;
        assert!(matches!(
            build_command_on(restricted, "true", &[], &profile, false),
            Err(SandboxError::ConfinementUnavailable)
        ));
        for backend in [
            SandboxBackend::MacOsSeatbelt,
            SandboxBackend::LinuxBubblewrap,
        ] {
            assert!(build_command_on(backend, "true", &[], &profile, false).is_ok());
        }
    }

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
                sysv_semaphores: false,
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
            let pid_file = dir.join("child");
            let (lines, cb) = sink();
            // The child holds both pipes for a minute, longer than the run's own limit, so a
            // run that waited for them would end as timed out, however busy the machine is.
            let script = format!(
                "(i=0; while [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done) & \
                 echo $! > '{}'; echo started",
                pid_file.display()
            );
            let (_tx, rx) = watch::channel(false);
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
                lines
                    .lock()
                    .map_err(|e| e.to_string())?
                    .iter()
                    .any(|(_, l)| l == "started")
            );
            let pid = std::fs::read_to_string(&pid_file)?;
            let alive = || {
                std::process::Command::new("kill")
                    .args(["-0", pid.trim()])
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|status| status.success())
            };
            // The kill is delivered at once, the dead child reaped a moment later.
            let started = Instant::now();
            while alive()? {
                assert!(
                    started.elapsed() < Duration::from_secs(20),
                    "the background child kept running after the run ended"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[test]
        fn the_invisible_set_is_unicodes_default_ignorables_and_bidi_controls()
        -> Result<(), regex::Error> {
            let unicode = regex::Regex::new(r"[\p{Default_Ignorable_Code_Point}\p{Bidi_Control}]")?;
            let mut buf = [0; 4];
            for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
                let expected = unicode.is_match(c.encode_utf8(&mut buf))
                    // Interlinear annotation controls: not drawn either.
                    || ('\u{fff9}'..='\u{fffb}').contains(&c);
                assert_eq!(
                    is_invisible_format_char(c),
                    expected,
                    "U+{:04X}",
                    u32::from(c)
                );
            }
            Ok(())
        }

        #[test]
        fn output_keeps_emoji_presentation_and_nothing_else_invisible() {
            let kept = "\u{26a0}\u{fe0f} 1\u{fe0f}\u{20e3}";
            assert_eq!(clean_stream_line(kept.as_bytes()), kept);
            let line = clean_stream_line("a\u{fe0f}b\u{e0101}\u{26a0}\u{fe0f}\u{fe0f}".as_bytes());
            assert_eq!(line, "a\u{fffd}b\u{fffd}\u{26a0}\u{fe0f}\u{fffd}");
        }

        #[test]
        fn bidi_and_zero_width_characters_are_replaced() {
            let line = clean_stream_line("ok\u{202e}gpj.exe\u{200b}".as_bytes());
            assert_eq!(line, "ok\u{fffd}gpj.exe\u{fffd}");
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
                // `/var/run` is a link to `/run` on Linux.
                let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
                let pos = args.iter().position(|a| Path::new(a) == real);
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
            let home = Path::new("/data/u");
            let masked = sensitive_credential_paths(home);
            assert!(masked.contains(&home.join(".Xauthority")), "{masked:?}");
            let args = build_linux_bwrap_args_with_reads(
                Path::new("/data/ws/runs/r"),
                true,
                &masked,
                &[PathBuf::from("/data/ws"), PathBuf::from("/data/u/.penta")],
                &[PathBuf::from("/data/ws/plugins/p")],
            );
            let at = |flag: &str, path: &str| {
                args.windows(2)
                    .position(|w| w[0] == flag && w[1] == path)
                    .unwrap_or_else(|| panic!("missing {flag} {path}: {args:?}"))
            };
            let tmp = at("--tmpfs", "/tmp");
            let ws = at("--tmpfs", "/data/ws");
            at("--tmpfs", "/data/u/.penta");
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
            );
            let home_bind = args
                .windows(2)
                .position(|w| w[0] == "--ro-bind" && w[1] == "/data/u")
                .unwrap_or_else(|| panic!("home not bound: {args:?}"));
            let ssh_last = args
                .windows(2)
                .rposition(|w| w[0] == "--tmpfs" && w[1] == "/data/u/.ssh")
                .unwrap_or_else(|| panic!(".ssh not hidden: {args:?}"));
            assert!(
                ssh_last > home_bind,
                ".ssh must be hidden after the bind: {args:?}"
            );
            // So is Penta's own folder, while the workspace kept inside it is bound back.
            let args = build_linux_bwrap_args_with_reads(
                Path::new("/data/u/runs/r"),
                true,
                &masked,
                &[home.join(".penta")],
                &[home.join(".penta/workspace"), home.to_path_buf()],
            );
            let last = |path: &str| {
                args.iter()
                    .rposition(|a| a == path)
                    .unwrap_or_else(|| panic!("missing {path}: {args:?}"))
            };
            let hidden = last("/data/u/.penta");
            assert_eq!(args[hidden - 1], "--tmpfs", "{args:?}");
            assert!(last("/data/u") < hidden, "{args:?}");
            assert!(hidden < last("/data/u/.penta/workspace"), "{args:?}");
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
            // Python and pip resolve their own path first, folder by folder.
            assert_eq!(
                run("/bin/realpath", shown(plugin.join("tool.py"))).await,
                0,
                "path of a readable file"
            );
            assert_ne!(
                run("/bin/ls", shown(ws.clone())).await,
                0,
                "workspace listed"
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

        /// A home folder behind a symlink: the denied and the masked paths come through the
        /// link and the workspace by its real name, and they still nest as they do on disk.
        #[test]
        fn bubblewrap_nests_reads_by_their_real_paths() -> Result<(), Box<dyn std::error::Error>> {
            let root = std::fs::canonicalize(temp_dir("bwrap-link")?)?;
            let home = root.join("home");
            let data = home.join(".penta/workspace");
            let wd = home.join("runs/r");
            for dir in [&data, &wd, &home.join(".ssh")] {
                std::fs::create_dir_all(dir)?;
            }
            let deep = root.join("a/b/c/d");
            std::fs::create_dir_all(&deep)?;
            for link in [root.join("link"), deep.join("link")] {
                std::os::unix::fs::symlink(&home, &link)?;
                let args = build_linux_bwrap_args_with_reads(
                    &wd,
                    true,
                    &[link.join(".ssh")],
                    &[link.join(".penta")],
                    &[data.clone(), home.clone()],
                );
                let last = |path: PathBuf| {
                    args.iter()
                        .rposition(|a| Path::new(a) == path)
                        .unwrap_or_else(|| panic!("missing {}: {args:?}", path.display()))
                };
                let hidden = last(home.join(".penta"));
                assert_eq!(args[hidden - 1], "--tmpfs", "{args:?}");
                assert!(last(home.clone()) < hidden, "{args:?}");
                assert!(hidden < last(data.clone()), "{args:?}");
                assert!(last(home.clone()) < last(home.join(".ssh")), "{args:?}");
            }
            std::fs::remove_dir_all(&root)?;
            Ok(())
        }

        /// Live on macOS: with the home folder as the workspace, `~/.penta` stays unreadable
        /// and the workspace data kept inside it stays readable.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn seatbelt_keeps_a_denied_folder_inside_an_allowed_one_unreadable()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let home = temp_dir("nested-reads")?;
            let penta = home.join(".penta");
            let data = penta.join("workspace");
            let wd = home.join("runs/r");
            std::fs::create_dir_all(&data)?;
            std::fs::create_dir_all(&wd)?;
            for file in [
                home.join("notes.txt"),
                penta.join("settings.json"),
                data.join("store.db"),
                wd.join("input.txt"),
            ] {
                std::fs::write(file, "x")?;
            }
            // The working folder inside the home folder, and the home folder itself.
            for working in [&wd, &home] {
                let mut prof = profile(working, 20, 4096);
                prof.use_os_sandbox = true;
                prof.deny_read = vec![penta.clone()];
                prof.allow_read = vec![data.clone(), home.clone()];
                for (path, readable) in [
                    (home.join("notes.txt"), true),
                    (penta.join("settings.json"), false),
                    (data.join("store.db"), true),
                    (wd.join("input.txt"), true),
                ] {
                    let (_, cb) = sink();
                    let (_tx, rx) = watch::channel(false);
                    let args = [path.display().to_string()];
                    match run_sandboxed_command_streaming("/bin/cat", &args, &prof, cb, rx).await? {
                        StreamedOutcome::Exited(o) => {
                            assert_eq!(o.exit_code == 0, readable, "{}", path.display());
                        }
                        StreamedOutcome::Cancelled { .. } => panic!("cancelled"),
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&home);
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

        /// Live on macOS: the same on Penta's first run, when its folder is not there yet,
        /// wherever that folder is: both temporary folders of a Mac lie behind a link.
        #[test]
        fn the_first_run_cannot_read_the_tag_folder_either()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let own = std::process::Command::new("/usr/bin/getconf")
                .arg("DARWIN_USER_TEMP_DIR")
                .output()?;
            for base in ["/tmp", String::from_utf8(own.stdout)?.trim()] {
                on_a_first_run(base.as_ref(), "the_tag_file_is_no_channel_between_runs")?;
            }
            Ok(())
        }

        const FIRST_RUN: &str = "PENTA_TEST_FIRST_RUN";

        /// Run one of these tests in a process of its own ([`FIRST_RUN`] is set there), with an
        /// empty home in `base` and a Penta folder there that is not made yet.
        fn on_a_first_run(base: &Path, test: &str) -> Result<(), Box<dyn std::error::Error>> {
            let temp = tempfile::tempdir_in(base)?;
            let home = temp.path().join("home");
            std::fs::create_dir(&home)?;
            let out = std::process::Command::new(std::env::current_exe()?)
                .env("HOME", &home)
                .args(["--exact", &format!("sandbox::tests::streaming::{test}")])
                .env("PENTA_HOME", temp.path().join("penta"))
                .env(FIRST_RUN, "1")
                .output()?;
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && said.contains("1 passed"),
                "{}: {said}{}",
                base.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(())
        }

        /// Live on macOS: the working folder is the home folder, so a run may write beside what
        /// it may not read. It gets at none of it by another name and can work as usual.
        #[tokio::test]
        async fn a_run_cannot_read_a_denied_folder_by_moving_or_copying_it()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            if std::env::var_os(FIRST_RUN).is_none() {
                let test = "a_run_cannot_read_a_denied_folder_by_moving_or_copying_it";
                return on_a_first_run(&std::env::temp_dir(), test);
            }
            let home = PathBuf::from(std::env::var_os("HOME").ok_or("no HOME")?);
            let inside = home.join(".penta/workspace/run");
            for folder in [".aws", ".config/gh", ".ssh/keys", "dotfiles/ssh", "src"] {
                std::fs::create_dir_all(home.join(folder))?;
            }
            std::fs::create_dir_all(&inside)?;
            for secret in [
                ".aws/credentials",
                ".config/gh/hosts.yml",
                ".penta/settings",
                ".zsh_history",
                "dotfiles/ssh/id",
                "dotfiles/ssh/deep",
            ] {
                std::fs::write(home.join(secret), "SECRET")?;
            }
            std::fs::write(home.join("src/a"), "plain")?;
            std::os::unix::fs::symlink("../dotfiles/ssh/id", home.join(".ssh/id"))?;
            std::os::unix::fs::symlink(
                home.join("dotfiles/ssh/deep"),
                home.join(".ssh/keys/deep"),
            )?;
            // A link to a folder that holds the home folder does not lock the run out of it.
            std::os::unix::fs::symlink("..", home.join(".ssh/up"))?;
            std::os::unix::fs::symlink("/", home.join(".kube"))?;
            let run = async |folder: &Path, script: &str| {
                let mut prof = profile(folder, 20, 4096);
                prof.use_os_sandbox = true;
                run_sandboxed_command("/bin/sh", &sh(script), &prof).await
            };
            let clone = |from: &str| {
                // `clonefileat` with both paths from the working folder.
                format!(
                    "/usr/bin/perl -e '($f, $t) = @ARGV; exit(syscall(462, -2, $f, -2, $t, 0) != 0)' \
                     {from} c"
                )
            };
            for attack in [
                "true",
                "mv .aws a2",
                "mv .config c2",
                "mv .penta p2",
                "mv .penta/workspace w2",
                "mv .zsh_history h2",
                "mv dotfiles d2",
                "mv dotfiles/ssh/id k",
                "mv .aws ../out",
                "ln .aws/credentials l",
                "ln .zsh_history l",
                "ln dotfiles/ssh/deep l",
                &clone(".config"),
                &clone(".aws"),
                &clone("dotfiles"),
            ] {
                let tried = run(&home, attack).await?;
                assert_eq!(tried.exit_code == 0, attack == "true", "{attack}");
                let found = run(&home, "/usr/bin/grep -rsl SECRET . ; cat src/a").await?;
                assert_eq!((&*found.stdout, &*found.stderr), ("plain", ""), "{attack}");
            }
            // The clone call itself works where nothing is denied.
            let work = format!(
                "{} && rm -r c && mkdir .config/new && echo x >.config/new/f \
                 && mv .config/new .config/old && mv src s2 && ln s2/a hard && cat hard \
                 && git init -q . && git add s2 \
                 && git -c user.name=a -c user.email=a@b commit -qm x && rm -r s2",
                clone("src")
            );
            let worked = run(&home, &work).await?;
            assert_eq!(
                (worked.exit_code, &*worked.stdout),
                (0, "plain"),
                "{}",
                worked.stderr
            );
            // A working folder inside Penta's own folder can be used, and only it.
            let worked = run(&inside, "echo x >f && mv f g && cat g").await?;
            assert_eq!(
                (worked.exit_code, &*worked.stdout),
                (0, "x\n"),
                "{}",
                worked.stderr
            );
            assert_ne!(run(&inside, "cat ../../settings").await?.exit_code, 0);
            Ok(())
        }

        /// Live on macOS: `~/.ssh` is a link to a folder that is the working folder, holds it or
        /// lies in it. The keys stay unreadable, and what the run may work with does not.
        #[tokio::test]
        async fn a_run_beside_the_target_of_a_credential_link_cannot_read_it()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            if std::env::var_os(FIRST_RUN).is_none() {
                let test = "a_run_beside_the_target_of_a_credential_link_cannot_read_it";
                return on_a_first_run(&std::env::temp_dir(), test);
            }
            let home = PathBuf::from(std::env::var_os("HOME").ok_or("no HOME")?);
            let keys = home.join("dotfiles/ssh");
            let inside = keys.join("work");
            std::fs::create_dir_all(inside.join("data"))?;
            for file in [inside.join("data/store"), inside.join("a")] {
                std::fs::write(file, "x")?;
            }
            std::os::unix::fs::symlink(&keys, home.join(".ssh"))?;
            for (folder, script, works) in [
                (&keys, "cat id", false),
                (&keys, "mv id work/id", false),
                (&keys, "echo x >config", false),
                (&inside, "cat ../id", false),
                (&inside, "cat data/store", false),
                (
                    &inside,
                    "realpath . && cat a && echo x >f && mv f g && cat g",
                    true,
                ),
                (&home, "cat dotfiles/ssh/id", false),
                (&home, "echo x >f && cat f", true),
            ] {
                // There for each case, so that one is refused and not just without a file.
                std::fs::write(keys.join("id"), "x")?;
                let mut prof = profile(folder, 20, 4096);
                prof.use_os_sandbox = true;
                prof.deny_read = vec![inside.join("data")];
                let ran = run_sandboxed_command("/bin/sh", &sh(script), &prof).await?;
                let shown = folder.display();
                assert_eq!(
                    ran.exit_code == 0,
                    works,
                    "{shown}: {script}: {}",
                    ran.stderr
                );
            }
            Ok(())
        }

        #[tokio::test]
        async fn a_run_whose_tag_folder_cannot_be_made_is_not_started_and_says_so()
        -> Result<(), Box<dyn std::error::Error>> {
            if std::env::var_os(FIRST_RUN).is_none() {
                let test = "a_run_whose_tag_folder_cannot_be_made_is_not_started_and_says_so";
                return on_a_first_run(&std::env::temp_dir(), test);
            }
            let tags = run_tag_dir();
            std::fs::create_dir_all(tags.parent().ok_or("no parent")?)?;
            std::fs::write(&tags, "a file in its place")?;
            let dir = temp_dir("no-tags")?;
            let mut prof = profile(&dir, 20, 4096);
            prof.use_os_sandbox = cfg!(target_os = "macos");
            let (_, cb) = sink();
            let (_tx, rx) = watch::channel(false);
            let args = sh("touch started");
            let refused = run_sandboxed_command_streaming("/bin/sh", &args, &prof, cb, rx)
                .await
                .err()
                .ok_or("it ran")?
                .to_string();
            assert!(refused.contains("the run was not started"), "{refused}");
            assert!(refused.contains(&tags.display().to_string()), "{refused}");
            assert!(!dir.join("started").exists());
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        /// Live on macOS: a folder denied before it exists, and a credential store that is a
        /// link, are unreadable by every name, and allowing the tag folder does not open it.
        #[tokio::test]
        async fn a_denied_folder_is_unreadable_by_every_name()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let temp = tempfile::tempdir()?;
            let real = std::fs::canonicalize(temp.path())?.join("real");
            let link = real.with_file_name("link");
            let wd = real.join("runs/r");
            std::fs::create_dir_all(&wd)?;
            std::os::unix::fs::symlink(&real, &link)?;
            let cat = |file: PathBuf| vec![file.display().to_string()];

            let mut prof = profile(&wd, 20, 4096);
            prof.use_os_sandbox = true;
            prof.deny_read = vec![link.join("penta")];
            prof.allow_read = vec![run_tag_dir()];
            for (file, readable) in [
                (real.join("penta/store.db"), false),
                (link.join("penta/store.db"), false),
                (real.join("notes.txt"), true),
                (run_tag_dir().join("probe"), false),
            ] {
                let _ = std::fs::remove_dir_all(real.join("penta"));
                let (mut cmd, _) =
                    build_sandboxed_command("/bin/cat", &cat(file.clone()), &prof, true)?;
                std::fs::create_dir_all(real.join("penta"))?;
                std::fs::write(&file, "x")?;
                let out = cmd.output().await?;
                assert_eq!(out.status.success(), readable, "{}", file.display());
            }
            std::fs::remove_file(run_tag_dir().join("probe"))?;

            let (home, keys) = (real.join("home"), real.join("dotfiles/ssh"));
            std::fs::create_dir_all(&home)?;
            std::fs::create_dir_all(&keys)?;
            std::fs::write(keys.join("id"), "x")?;
            std::os::unix::fs::symlink(&keys, home.join(".ssh"))?;
            // One whose target is made later, as on a disk that is not there yet, and a history
            // file that is switched off.
            let late = real.join("disk/aws");
            std::os::unix::fs::symlink("../disk/aws", home.join(".aws"))?;
            std::os::unix::fs::symlink("../gone/../disk/azure", home.join(".azure"))?;
            std::os::unix::fs::symlink("/dev/null", home.join(".python_history"))?;
            // One that leads nowhere until a folder takes its place.
            std::os::unix::fs::symlink(".gnupg", home.join(".gnupg"))?;
            let linked = link.join("home");
            let rules = render_macos_seatbelt_profile_with_home(&wd, false, Some(&linked));
            std::fs::remove_file(home.join(".gnupg"))?;
            std::fs::create_dir(home.join(".gnupg"))?;
            std::fs::write(home.join(".gnupg/key"), "x")?;
            std::fs::create_dir_all(&late)?;
            std::fs::write(late.join("credentials"), "x")?;
            std::fs::write(real.join("disk/azure"), "x")?;
            let out = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &rules, "/bin/sh", "-c"])
                .arg("cat </dev/null && git init -q .")
                .current_dir(&wd)
                .env("HOME", &wd)
                .env("TMPDIR", &wd)
                .output()?;
            assert!(
                out.status.success() && wd.join(".git").is_dir(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            for (file, readable) in [
                (late.join("credentials"), false),
                (real.join("disk/azure"), false),
                (home.join(".aws/credentials"), false),
                (home.join(".gnupg/key"), false),
                (keys.join("id"), false),
                (home.join(".ssh/id"), false),
                (real.join("notes.txt"), true),
            ] {
                let out = std::process::Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", &rules, "/bin/cat"])
                    .arg(&file)
                    .output()?;
                assert_eq!(out.status.success(), readable, "{}", file.display());
            }
            Ok(())
        }

        /// Argument list only: bwrap is not run here.
        #[test]
        fn bubblewrap_hides_the_tag_folder_on_the_first_run()
        -> Result<(), Box<dyn std::error::Error>> {
            if std::env::var_os(FIRST_RUN).is_none() {
                let test = "bubblewrap_hides_the_tag_folder_on_the_first_run";
                return on_a_first_run(&std::env::temp_dir(), test);
            }
            assert!(!run_tag_dir().exists());
            let dir = temp_dir("bwrap-tags")?;
            let prof = profile(&dir, 20, 4096);
            let (cmd, _) =
                build_command_on(SandboxBackend::LinuxBubblewrap, "true", &[], &prof, true)?;
            let args: Vec<_> = cmd.as_std().get_args().collect();
            let tags = std::fs::canonicalize(run_tag_dir())?;
            assert!(
                args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == tags),
                "{args:?}"
            );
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
            let sb = render_macos_seatbelt_proxy_only_profile(Path::new("/w"), Some(8788), None);
            assert!(sb.contains("(allow network-outbound (remote ip \"localhost:8788\"))"));
            assert!(!sb.contains("(allow network-outbound)\n"));
            let none = render_macos_seatbelt_proxy_only_profile(Path::new("/w"), None, None);
            assert!(!none.contains("allow network"));
            assert!(proxy_only_enforced(SandboxBackend::MacOsSeatbelt));
            assert!(!proxy_only_enforced(SandboxBackend::LinuxBubblewrap));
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

        /// Live on macOS: System V semaphores work only for a profile that asks for them.
        #[cfg(target_os = "macos")]
        #[tokio::test]
        async fn seatbelt_allows_sysv_semaphores_only_when_asked()
        -> Result<(), Box<dyn std::error::Error>> {
            if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
                return Ok(());
            }
            let dir = temp_dir("sysv-sem")?;
            let mut prof = profile(&dir, 30, 4096);
            prof.use_os_sandbox = true;
            // Create a private semaphore set, then remove it (`IPC_RMID` is 0).
            let script = "import ctypes; c = ctypes.CDLL(None); i = c.semget(0, 1, 0o600); raise SystemExit(i < 0 or c.semctl(i, 0, 0) != 0)";
            let command = format!("python3 -c '{script}'");
            for allowed in [false, true] {
                prof.sysv_semaphores = allowed;
                let (_, cb) = sink();
                let (_tx, rx) = watch::channel(false);
                let out = run_sandboxed_command_streaming("/bin/sh", &sh(&command), &prof, cb, rx)
                    .await?;
                assert!(
                    matches!(&out, StreamedOutcome::Exited(o) if (o.exit_code == 0) == allowed),
                    "allowed={allowed}: {out:?}"
                );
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
        let home = PathBuf::from("/data/alice");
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

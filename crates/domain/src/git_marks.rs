//! Git marks for a folder: which files `git status` calls changed, untracked or ignored.
//!
//! The folder is untrusted: it may hold a repository dumped from a target, whose `.git/config`
//! can name programs git runs (a `filter` driver runs when status re-hashes a changed file, a
//! `core.fsmonitor`, a pager, `diff.*.textconv`, ...). So git is never started on a repository
//! until its own configuration has been read here, through the confined reader, and found to
//! name nothing: any section or key that can run a program, pull in another file or is not
//! understood turns the marks off. Git itself runs with an empty environment, no system or
//! user configuration, submodules left alone, a bounded read and a wall-clock timeout.

use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::code_review::{CodeReviewError, ConfinedRepo, GitMarks};

/// Largest `git status` output read.
const MAX_STATUS_BYTES: usize = 1024 * 1024;
/// Largest repository configuration read.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;
/// Most of git's own error text kept.
const MAX_STDERR_BYTES: usize = 4096;
/// How long git may take.
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

/// How git is started: its search path, the most output read and how long it may run.
pub(crate) struct GitRun {
    pub path: OsString,
    pub cap: usize,
    pub timeout: Duration,
}

impl Default for GitRun {
    fn default() -> Self {
        #[cfg(unix)]
        let path = OsString::from("/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin");
        #[cfg(not(unix))]
        let path = std::env::var_os("PATH").unwrap_or_default();
        Self {
            path,
            cap: MAX_STATUS_BYTES,
            timeout: STATUS_TIMEOUT,
        }
    }
}

fn off(reason: impl Into<String>) -> CodeReviewError {
    CodeReviewError::GitMarksOff {
        reason: reason.into(),
    }
}

/// Not in a git work tree: an error with nothing to say about it.
fn not_a_repository() -> CodeReviewError {
    CodeReviewError::GitCommandFailed {
        status: None,
        stderr: String::new(),
    }
}

/// The nearest folder at or above `from` that holds `.git`, which must be a real folder.
fn repository_top(from: &Path) -> Result<PathBuf, CodeReviewError> {
    for dir in from.ancestors() {
        match std::fs::symlink_metadata(dir.join(".git")) {
            Ok(meta) if meta.is_dir() => return Ok(dir.to_path_buf()),
            Ok(_) => return Err(off("this folder is a linked work tree or submodule")),
            Err(_) => {}
        }
    }
    Err(not_a_repository())
}

/// Where the folder is in the repository that holds it, ending in `/`; empty at its top, and
/// where there is none.
#[must_use]
pub fn place_in_repository(repo: &ConfinedRepo) -> String {
    let root = repo.root_path();
    let top = root.ancestors().find(|dir| dir.join(".git").exists());
    let inside = top.and_then(|top| root.strip_prefix(top).ok());
    match inside.and_then(Path::to_str) {
        Some(inside) if !inside.is_empty() => format!("{}/", inside.replace('\\', "/")),
        _ => String::new(),
    }
}

pub(crate) fn status(repo: &ConfinedRepo, run: &GitRun) -> Result<GitMarks, CodeReviewError> {
    let root = repo.root_path();
    let top = repository_top(root)?;
    let top_repo = ConfinedRepo::open(&top)?;
    // A work tree that borrows another repository's data is not read.
    if top.join(".git/commondir").exists() {
        return Err(off("this repository shares its data with another one"));
    }
    let prefix = root
        .strip_prefix(&top)
        .map_err(|_| off("the folder is not inside the repository"))?
        .to_str()
        .ok_or_else(|| off("the path is not UTF-8"))?
        .replace('\\', "/");
    let prefix = if prefix.is_empty() {
        prefix
    } else {
        format!("{prefix}/")
    };

    let before = read_config(&top_repo)?;
    let mut cmd = hardened(run, root, &top);
    cmd.args([
        "status",
        "--porcelain=v1",
        "-z",
        "--ignored=traditional",
        "--untracked-files=normal",
        "--ignore-submodules=all",
        "--",
        ".",
    ]);
    let (raw, truncated) = run_bounded(cmd, run.cap, run.timeout)?;
    if read_config(&top_repo)? != before {
        return Err(off("its configuration changed while git ran"));
    }
    Ok(parse(&raw, &prefix, truncated))
}

/// A git command with an empty environment, no system or user configuration and the program-
/// running settings off, pointed at the repository whose work tree is `top` and run from `root`.
fn hardened(run: &GitRun, root: &Path, top: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", &run.path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C");
    #[cfg(windows)]
    if let Some(v) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", v);
    }
    cmd.arg("--no-pager")
        .arg("--no-optional-locks")
        .args(["-c", "core.fsmonitor=false"])
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(["-c", "core.untrackedCache=false"])
        .args(["-c", "core.quotepath=false"])
        .args(["-c", "submodule.recurse=false"])
        .args(["-c", "status.submoduleSummary=false"])
        .arg("-C")
        .arg(root)
        .arg(format!("--git-dir={}", top.join(".git").display()))
        .arg(format!("--work-tree={}", top.display()));
    cmd
}

/// The unified diff of the files under `repo`'s root, paths relative to it, from where `head`
/// left `base` to `head`, or to the files as they are now without one: what `base` got since
/// then is not in it. The caller has validated both refs. The repository's configuration is
/// checked before git starts and again after, as for [`status`]; no external diff program or
/// text conversion runs.
/// A diff over `run.cap` bytes is an error, not a cut diff.
pub(crate) fn diff(
    repo: &ConfinedRepo,
    base: &str,
    head: Option<&str>,
    run: &GitRun,
) -> Result<Vec<u8>, CodeReviewError> {
    let root = repo.root_path();
    let top = repository_top(root)?;
    let top_repo = ConfinedRepo::open(&top)?;
    if top.join(".git/commondir").exists() {
        return Err(off("this repository shares its data with another one"));
    }
    let before = read_config(&top_repo)?;
    let mut cmd = hardened(run, root, &top);
    cmd.args([
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        // A moved submodule is a change; what is inside one is not looked at.
        "--ignore-submodules=dirty",
        "--submodule=short",
        "--relative",
        "--unified=3",
        // The repository's configuration can choose others, which the reader does not know.
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ]);
    match head {
        Some(head) => cmd.arg(format!("{base}...{head}")),
        None => cmd.args(["--merge-base", base]),
    };
    cmd.args(["--", "."]);
    let (raw, truncated) = run_bounded(cmd, run.cap, run.timeout)?;
    if read_config(&top_repo)? != before {
        return Err(off("its configuration changed while git ran"));
    }
    if truncated {
        return Err(CodeReviewError::DiffTooLarge { limit: run.cap });
    }
    Ok(raw)
}

/// The repository's configuration, read through the confined reader and checked: an `Err` when
/// it cannot be read or names anything git would run.
fn read_config(top_repo: &ConfinedRepo) -> Result<Vec<u8>, CodeReviewError> {
    // Objects read from another place on disk: the repository is not what it holds.
    match top_repo.read_file_bytes_with_limit(".git/objects/info/alternates", 1) {
        Err(CodeReviewError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(off("it borrows objects from another repository")),
    }
    let config = match top_repo.read_file_bytes_with_limit(".git/config", MAX_CONFIG_BYTES) {
        Ok(bytes) => bytes,
        Err(CodeReviewError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(off(format!("its configuration cannot be read ({e})"))),
    };
    let Ok(text) = std::str::from_utf8(&config) else {
        return Err(off("its configuration is not understood"));
    };
    match config_risk(text) {
        Some(why) => Err(off(why)),
        None => Ok(config),
    }
}

/// Starts `cmd` and reads at most `cap` bytes of its output within `timeout`. A longer output
/// stops the child and is reported as cut; a child that runs out of time is killed.
fn run_bounded(
    mut cmd: Command,
    cap: usize,
    timeout: Duration,
) -> Result<(Vec<u8>, bool), CodeReviewError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    // What git says on failure: the first bytes only, the rest is read and dropped so the
    // child never blocks on a full pipe.
    let errors = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut chunk = [0_u8; 1024];
            while let Ok(n) = err.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let room = MAX_STDERR_BYTES.saturating_sub(kept.len());
                kept.extend_from_slice(&chunk[..n.min(room)]);
            }
            String::from_utf8_lossy(&kept).trim().to_string()
        })
    });
    let Some(mut out) = child.stdout.take() else {
        stop(&mut child);
        return Err(CodeReviewError::Io(io::Error::other(
            "failed to capture git stdout",
        )));
    };
    let (tx, rx) = mpsc::channel();
    // The thread ends when the pipe closes, which killing the child does.
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 8192];
        let mut truncated = false;
        let res = loop {
            match out.read(&mut chunk) {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    let room = cap - buf.len();
                    if n > room {
                        buf.extend_from_slice(&chunk[..room]);
                        truncated = true;
                        break Ok(());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) => break Err(e),
            }
        };
        let _ = tx.send((buf, truncated, res));
    });
    let started = Instant::now();
    let Ok((buf, truncated, res)) = rx.recv_timeout(timeout) else {
        stop(&mut child);
        return Err(CodeReviewError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "git timed out",
        )));
    };
    if let Err(e) = res {
        stop(&mut child);
        return Err(e.into());
    }
    if truncated {
        stop(&mut child);
        return Ok((buf, true));
    }
    loop {
        match child.try_wait()? {
            Some(status) if status.success() => return Ok((buf, false)),
            Some(status) => {
                return Err(CodeReviewError::GitCommandFailed {
                    status: status.code(),
                    stderr: errors
                        .and_then(|handle| handle.join().ok())
                        .unwrap_or_default(),
                });
            }
            None if started.elapsed() >= timeout => {
                stop(&mut child);
                return Err(CodeReviewError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "git timed out",
                )));
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// The marks in `git status -z` output; `prefix` is the folder's place in the repository.
/// A cut output stops at its last whole record.
fn parse(raw: &[u8], prefix: &str, truncated: bool) -> GitMarks {
    let raw = if truncated {
        &raw[..raw.iter().rposition(|b| *b == 0).map_or(0, |i| i + 1)]
    } else {
        raw
    };
    let mut marks = GitMarks {
        truncated,
        ..GitMarks::default()
    };
    let mut fields = raw.split(|b| *b == 0).filter(|f| !f.is_empty());
    while let Some(field) = fields.next() {
        let Some((code, path)) = field.split_at_checked(3) else {
            continue;
        };
        let (x, y) = (code[0] as char, code[1] as char);
        // A rename or copy is followed by the path it came from.
        if matches!(x, 'R' | 'C') {
            fields.next();
        }
        let Ok(path) = std::str::from_utf8(path) else {
            continue;
        };
        let Some(rel) = path.strip_prefix(prefix) else {
            continue;
        };
        let rel = rel.to_string();
        if x == '!' {
            marks.ignored.push(rel);
        } else if x == '?' {
            marks.changed.push((rel, '?'));
        } else {
            let mark = if y != ' ' { y } else { x };
            marks.changed.push((rel, mark));
        }
    }
    marks
}

/// Why git must not be started on a repository with this configuration, if it must not.
/// Fails closed: a line that is not understood is a reason.
fn config_risk(text: &str) -> Option<String> {
    let unreadable = || Some("its configuration is not understood".to_string());
    // Anything but printable text, tabs and line ends is not understood, and neither is a line
    // that ends in a backslash: git may read it as a continuation, a comment's end or neither,
    // and no reading is trusted.
    if text
        .bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f)
    {
        return unreadable();
    }
    let mut section = String::new();
    let mut sub: Option<String> = None;
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.contains('\r') {
            return unreadable();
        }
        let line = raw.trim();
        if line.ends_with('\\') {
            return unreadable();
        }
        let mut rest = line;
        if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
            continue;
        }
        if let Some(header) = rest.strip_prefix('[') {
            let name_end = header
                .find(|c: char| c.is_whitespace() || c == '"' || c == ']' || c == '.')
                .unwrap_or(header.len());
            let name = header[..name_end].to_ascii_lowercase();
            let after = &header[name_end..];
            let (subsection, tail) = if let Some(q) = after.trim_start().strip_prefix('"') {
                let mut end = None;
                let mut escaped = false;
                for (i, c) in q.char_indices() {
                    if escaped {
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        end = Some(i);
                        break;
                    }
                }
                let Some(end) = end else { return unreadable() };
                let Some(tail) = q[end + 1..].trim_start().strip_prefix(']') else {
                    return unreadable();
                };
                (Some(q[..end].to_ascii_lowercase()), tail)
            } else if let Some(legacy) = after.strip_prefix('.') {
                let Some(close) = legacy.find(']') else {
                    return unreadable();
                };
                (
                    Some(legacy[..close].to_ascii_lowercase()),
                    &legacy[close + 1..],
                )
            } else if let Some(tail) = after.trim_start().strip_prefix(']') {
                (None, tail)
            } else {
                return unreadable();
            };
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return unreadable();
            }
            if let Some(why) = section_risk(&name) {
                return Some(why);
            }
            section = name;
            sub = subsection;
            rest = tail.trim();
            if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
                continue;
            }
        }
        if section.is_empty() {
            return unreadable();
        }
        let key_end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .unwrap_or(rest.len());
        let key = rest[..key_end].to_ascii_lowercase();
        let after = rest[key_end..].trim_start();
        if key.is_empty()
            || !key.starts_with(|c: char| c.is_ascii_alphabetic())
            || !(after.is_empty()
                || after.starts_with('=')
                || after.starts_with('#')
                || after.starts_with(';'))
        {
            return unreadable();
        }
        if let Some(why) = key_risk(&section, sub.as_deref(), &key) {
            return Some(why);
        }
    }
    None
}

fn section_risk(section: &str) -> Option<String> {
    match section {
        "filter" => Some("its configuration defines a filter program".to_string()),
        "include" | "includeif" => {
            Some("its configuration includes another configuration file".to_string())
        }
        "trace2" => Some("its configuration names a trace output".to_string()),
        _ => None,
    }
}

fn key_risk(section: &str, sub: Option<&str>, key: &str) -> Option<String> {
    let names_program = match (section, key) {
        (
            "core",
            "fsmonitor"
            | "worktree"
            | "sshcommand"
            | "pager"
            | "editor"
            | "attributesfile"
            | "askpass"
            | "gitproxy"
            | "alternaterefscommand",
        ) => true,
        ("diff", "external") => true,
        ("diff", "textconv" | "command") if sub.is_some() => true,
        (_, "promisor" | "partialclonefilter") => true,
        _ => false,
    };
    if names_program {
        return Some(format!(
            "its configuration sets {section}.{key}, which names a program or another place"
        ));
    }
    if section == "extensions" && !matches!(key, "objectformat" | "preciousobjects" | "noop") {
        return Some(format!("it uses the extension {key}, which is not known"));
    }
    None
}

#[cfg(test)]
mod tests;

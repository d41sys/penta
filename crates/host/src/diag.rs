//! Penta's own log files and crash reports, in `~/.penta/logs` (`PENTA_HOME/logs`): one
//! rotating log per program and one report per panic, readable by their owner only.
//!
//! Every message is redacted before it is kept, and nothing here is sent anywhere. A folder
//! that cannot be written, or that is not this user's own, leaves the program running without
//! them.

use std::backtrace::Backtrace;
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock, PoisonError, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use domain::AppLogLevel;
use domain::{AppLogEntry, LogRedactor, RotatingLogWriter};
use policy::{WorkspaceLock, WorkspaceRoot};
use protect::SecretScanner;
use regex::Regex;

/// A log file's size before it rotates; each program keeps [`BACKUPS`] older ones.
const MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;
const BACKUPS: usize = 2;
/// How much of a message is looked at, and how much of it is kept.
const MAX_RAW_BYTES: usize = 64 * 1024;
const MAX_MESSAGE_BYTES: usize = 2 * 1024;
/// The log lines a crash report ends with.
const RECENT_LINES: usize = 50;
const MAX_BACKTRACE_BYTES: usize = 64 * 1024;
/// Crash reports kept in the folder, and written by one run at most.
const KEPT_REPORTS: usize = 10;
const REPORTS_PER_RUN: u64 = 5;
/// How long a panicking thread waits for its report.
const REPORT_WAIT: Duration = Duration::from_secs(5);
/// How long a line waits for another process that is writing the same log.
const LOG_LOCK_WAIT: Duration = Duration::from_secs(1);

static GLOBAL: OnceLock<Diag> = OnceLock::new();

thread_local! {
    /// Set on the thread writing a report, so that a panic there is not reported again.
    static REPORTING: Cell<bool> = const { Cell::new(false) };
}

/// What a URL can carry a secret in: its user info and the values of its parameters, whatever
/// the scheme and whatever the parameter is called.
static URL_SECRETS: LazyLock<Option<[(Regex, &str); 2]>> = LazyLock::new(|| {
    let user = Regex::new(r#"([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s?#"']+@"#).ok()?;
    let value = Regex::new(r#"([?&#][^=&#?/\s"']+=)[^&#\s"']+"#).ok()?;
    Some([(user, "${1}[REDACTED]@"), (value, "${1}[REDACTED]")])
});

/// Secrets masked as for anything that leaves the workspace, URLs stripped of what they can
/// carry one in, then cut to a line's length.
#[must_use]
pub fn redact(text: &str) -> String {
    let Some(rules) = URL_SECRETS.as_ref() else {
        return "[REDACTED]".to_string();
    };
    let mut raw = std::borrow::Cow::Borrowed(&text[..text.floor_char_boundary(MAX_RAW_BYTES)]);
    for (rule, keep) in rules {
        if let std::borrow::Cow::Owned(stripped) = rule.replace_all(&raw, *keep) {
            raw = stripped.into();
        }
    }
    let mut safe = LogRedactor::scrub(&SecretScanner::new().redact_safe(&raw).0);
    safe.truncate(safe.floor_char_boundary(MAX_MESSAGE_BYTES));
    safe
}

/// One program's log in one folder.
#[derive(Debug)]
pub struct Diag {
    dir: PathBuf,
    program: &'static str,
    /// `None` when the folder is not fit to write in.
    writer: Option<RotatingLogWriter>,
    recent: Mutex<VecDeque<String>>,
    seq: AtomicU64,
    reports: AtomicU64,
}

impl Diag {
    /// The log `<program>.log` in `dir`, rotating at `max_bytes`.
    #[must_use]
    pub fn open(dir: PathBuf, program: &'static str, max_bytes: u64) -> Diag {
        let writer = private_dir(&dir, program).ok().map(|()| {
            RotatingLogWriter::new(dir.join(format!("{program}.log")), max_bytes, BACKUPS)
        });
        Diag {
            writer,
            dir,
            program,
            recent: Mutex::new(VecDeque::new()),
            seq: AtomicU64::new(0),
            reports: AtomicU64::new(0),
        }
    }

    /// Redacts `message` and appends it to the log.
    pub fn write(&self, level: AppLogLevel, target: &str, message: &str) {
        let entry = AppLogEntry {
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: now_ms(),
            level,
            target: target.to_string(),
            message: redact(message),
            fields: BTreeMap::new(),
        };
        {
            let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
            if recent.len() == RECENT_LINES {
                recent.pop_front();
            }
            recent.push_back(format!(
                "{} {} {} {}",
                entry.timestamp_ms,
                level.tag(),
                entry.target,
                entry.message
            ));
        }
        let Some(writer) = &self.writer else {
            return;
        };
        // Two processes of one program share the file: one rotates and appends at a time.
        // A holder that does not let go costs the wait, not the line.
        let _one = self.lock();
        // A full disk or a read-only folder never stops the program.
        let _ = writer.append_entry(&entry);
    }

    fn lock(&self) -> Option<WorkspaceLock> {
        WorkspaceRoot::open(&self.dir)
            .and_then(|root| root.lock_exclusive(format!("{}.lock", self.program), LOG_LOCK_WAIT))
            .ok()
    }

    fn report(&self, panic: &Panic, n: u64) -> std::io::Result<()> {
        private_dir(&self.dir, self.program)?;
        let at = now_ms();
        let pid = std::process::id();
        let mut text = format!(
            "Penta crash report\nprogram: {}\nversion: {}\ncommit: {}\nos: {} {}\npid: {pid}\ntime_ms: {at}\nthread: {}\nlocation: {}\nmessage: {}\n\nbacktrace:\n",
            self.program,
            env!("CARGO_PKG_VERSION"),
            env!("PENTA_COMMIT"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            redact(&panic.thread).replace('\n', " "),
            redact(&panic.location).replace('\n', " "),
            redact(&panic.message).replace('\n', "\n  "),
        );
        let mut trace = Capped(String::new(), MAX_BACKTRACE_BYTES);
        // An error only says the cap was reached.
        let _ = write!(trace, "{}", panic.backtrace);
        text.push_str(&trace.0);
        text.push_str("\nlast log lines:\n");
        // Not `lock`: the panicking thread may hold it.
        if let Ok(recent) = self.recent.try_lock() {
            for line in recent.iter() {
                text.push_str(line);
                text.push('\n');
            }
        }
        let name = format!("crash-{at:013}-{}-{pid}-{n}.txt", self.program);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(self.dir.join(name))?
            .write_all(text.as_bytes())?;
        for old in reports(&self.dir).into_iter().skip(KEPT_REPORTS) {
            let _ = fs::remove_file(old);
        }
        Ok(())
    }
}

/// What a panic says, taken on the panicking thread.
struct Panic {
    message: String,
    location: String,
    thread: String,
    backtrace: Backtrace,
}

struct Capped(String, usize);

impl std::fmt::Write for Capped {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let left = self.1.saturating_sub(self.0.len());
        self.0.push_str(&s[..s.floor_char_boundary(left)]);
        if s.len() > left {
            return Err(std::fmt::Error);
        }
        Ok(())
    }
}

/// Starts the log of `program` in Penta's folder and reports its panics there. Call once, first
/// thing in `main`. Without a home folder there is no log.
pub fn init(program: &'static str) {
    if let Some(dirs) = os::AppDirs::from_env() {
        init_in(dirs.logs_dir, program);
    }
}

/// [`init`] in the folder `dir`.
pub fn init_in(dir: PathBuf, program: &'static str) {
    if GLOBAL.set(Diag::open(dir, program, MAX_LOG_BYTES)).is_err() {
        return;
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // The default behaviour first: its message is out even if the report is not.
        previous(info);
        on_panic(info);
    }));
    // This first line also builds the redaction rules, before a panic needs them.
    log(
        AppLogLevel::Info,
        "penta",
        &format!(
            "{program} {} started (pid {})",
            env!("CARGO_PKG_VERSION"),
            std::process::id()
        ),
    );
}

/// Appends to the log [`init`] started; nothing before it.
pub fn log(level: AppLogLevel, target: &str, message: &str) {
    if let Some(diag) = GLOBAL.get() {
        diag.write(level, target, message);
    }
}

/// The folder of the log [`init`] started, when it is one to write in and read from.
#[must_use]
pub fn dir() -> Option<&'static Path> {
    GLOBAL
        .get()
        .filter(|diag| diag.writer.is_some())
        .map(|diag| diag.dir.as_path())
}

/// Runs inside the panic hook, where a second panic aborts the process: it takes what only this
/// thread knows and leaves the rest to another one, which may fail or stall on its own.
fn on_panic(info: &PanicHookInfo<'_>) {
    if REPORTING.get() {
        return;
    }
    let Some(diag) = GLOBAL.get() else {
        return;
    };
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("(no message)");
    let panic = Panic {
        message: message[..message.floor_char_boundary(MAX_RAW_BYTES)].to_string(),
        location: info.location().map(ToString::to_string).unwrap_or_default(),
        thread: std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_string(),
        backtrace: Backtrace::force_capture(),
    };
    let (done, wait) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("penta-crash-report".to_string())
        .spawn(move || {
            REPORTING.set(true);
            let n = diag.reports.fetch_add(1, Ordering::Relaxed);
            if n < REPORTS_PER_RUN {
                // There is nowhere left to tell that a report could not be written.
                let _ = diag.report(&panic, n);
            }
            // Every panic leaves this line, the fatal one after many caught ones too.
            diag.write(
                AppLogLevel::Error,
                "panic",
                &format!(
                    "thread {} panicked at {}: {}",
                    panic.thread, panic.location, panic.message
                ),
            );
            let _ = done.send(());
        });
    if spawned.is_ok() {
        let _ = wait.recv_timeout(REPORT_WAIT);
    }
}

/// The crash reports in `dir`, newest first.
#[must_use]
pub fn reports(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("crash-") && n.ends_with(".txt"))
        })
        .collect();
    // The time leads the name.
    found.sort_by(|a, b| b.cmp(a));
    found
}

/// Name and text of each crash report in `dir`, newest first, for a diagnostics export. The
/// log is one for every workspace, so an export, which may go to another one's customer, gets
/// neither a report's message nor its log lines.
#[must_use]
pub fn report_texts(dir: &Path) -> Vec<(String, String)> {
    let limit = 2 * MAX_BACKTRACE_BYTES as u64 + (RECENT_LINES * MAX_MESSAGE_BYTES) as u64;
    reports(dir)
        .into_iter()
        .take(KEPT_REPORTS)
        .filter_map(|path| {
            let name = path.file_name()?.to_string_lossy().into_owned();
            let mut text = String::new();
            fs::File::open(&path)
                .ok()?
                .take(limit)
                .read_to_string(&mut text)
                .ok()?;
            Some((name, without_other_work(&text)))
        })
        .collect()
}

fn without_other_work(report: &str) -> String {
    const LEFT_OUT: &str = "(left out of exports: it may name another workspace's targets; \
                            the file in Penta's log folder has it)";
    // The message is indented, so the first of each mark is the report's own.
    let parts = report
        .find("\nmessage: ")
        .zip(report.find("\n\nbacktrace:\n"))
        .filter(|(message, trace)| message < trace)
        .and_then(|(message, trace)| {
            let lines = trace + report[trace..].find("\nlast log lines:\n")?;
            Some((&report[..message], &report[trace..lines]))
        });
    match parts {
        Some((head, trace)) => {
            format!("{head}\nmessage: {LEFT_OUT}{trace}\nlast log lines: {LEFT_OUT}\n")
        }
        None => LEFT_OUT.to_string(),
    }
}

/// The newest crash report of `program` in `dir` that no earlier call returned.
#[must_use]
pub fn take_unseen_report(dir: &Path, program: &str) -> Option<PathBuf> {
    let part = format!("-{program}-");
    let newest = reports(dir).into_iter().find(|p| {
        p.file_name()
            .is_some_and(|n| n.to_string_lossy().contains(&part))
    })?;
    let name = newest.file_name()?.to_string_lossy().into_owned();
    let marker = dir.join(format!("{program}.seen"));
    if fs::read_to_string(&marker).is_ok_and(|seen| seen >= name) {
        return None;
    }
    // An unwritable folder says it again next time.
    let _ = fs::write(&marker, &name);
    Some(newest)
}

/// Makes `dir` and narrows it to its owner. Refused when it is a link, belongs to someone
/// else, or holds a link where one of `program`'s files goes: what is written there would be
/// read or redirected by whoever put it there.
fn private_dir(dir: &Path, program: &str) -> std::io::Result<()> {
    let refused = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    fs::create_dir_all(dir)?;
    let found = fs::symlink_metadata(dir)?;
    if !found.is_dir() {
        return Err(refused());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // Changing the mode already fails on another's folder, except for root.
        if found.uid() != rustix::process::geteuid().as_raw() {
            return Err(refused());
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let linked = ["log", "log.1", "log.2"].iter().any(|end| {
        fs::symlink_metadata(dir.join(format!("{program}.{end}")))
            .is_ok_and(|m| m.file_type().is_symlink())
    });
    if linked {
        return Err(refused());
    }
    Ok(())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

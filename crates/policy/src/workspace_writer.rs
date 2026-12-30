//! Which processes may work in a workspace at the same time.
//!
//! Two lock files, taken in this order: the writer's, then the guests'. A process enters a
//! workspace as one of three ([`Entry`]) and holds what it took for as long as it may write.
//! The operating system lets go of the locks of a process that dies. Commands that only read
//! open the database read-only and take no lock, and neither does the daemon, which does not
//! write the workspace.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use thiserror::Error;

use crate::fs_root::{FsConfinementError, WorkspaceLock, WorkspaceRoot};

/// The file the writer locks, in the workspace folder.
pub const WRITER_LOCK_FILE: &str = ".penta-writer.lock";
/// The file guests lock shared, and whoever works alone locks exclusively.
pub const GUEST_LOCK_FILE: &str = ".penta-guests.lock";
/// Who holds the writer lock: program and process id, one per line. A file of its own, as a
/// locked file cannot be read on every platform.
const WRITER_HOLDER_FILE: &str = ".penta-writer.holder";

/// How long a taken lock may still be on its way out (another thread closing it).
const WAIT: Duration = Duration::from_millis(250);
/// How long a guest waits for one that works alone, as the desktop app does while it opens.
const GUEST_WAIT: Duration = Duration::from_secs(10);

/// How a process works in a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// The desktop app, the proxy and most commands: one at a time, guests beside it. It starts
    /// alone when no guest is there, until [`WorkspaceHold::let_guests_in`].
    Main,
    /// An agent or a command that may run beside a main and beside other guests.
    Guest,
    /// Nobody else: what deletes, replaces or upgrades the database.
    Alone,
}

/// The right to work in a workspace; the locks are let go when the last clone is dropped.
#[derive(Debug, Clone)]
pub struct WorkspaceHold(Arc<Held>);

#[derive(Debug)]
struct Held {
    guests: WorkspaceLock,
    _writer: Option<WorkspaceLock>,
    alone: AtomicBool,
    workspace: PathBuf,
}

impl WorkspaceHold {
    /// Whether no other process is in the workspace, so the database may be upgraded.
    #[must_use]
    pub fn is_alone(&self) -> bool {
        self.0.alone.load(Ordering::SeqCst)
    }

    /// Stop working alone: guests may come in from now on.
    ///
    /// # Errors
    /// When the lock cannot be changed.
    pub fn let_guests_in(&self) -> Result<(), WorkspaceLockError> {
        if self.0.alone.swap(false, Ordering::SeqCst) {
            // Nobody takes the guests' lock exclusively without the writer's, which is held.
            self.0.guests.share().map_err(|e| WorkspaceLockError::Fs {
                workspace: self.0.workspace.clone(),
                source: e.into(),
            })?;
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum WorkspaceLockError {
    #[error(
        "workspace '{}' is already open for writing by {holder}. Close it, or run a command that \
         only reads (search, export, verify-integrity, doctor).",
        workspace.display()
    )]
    Held { workspace: PathBuf, holder: String },
    #[error(
        "workspace '{}' is in use by agents or commands (`mcp serve`, `agent`, ...). Close them \
         or run `penta-cli stop`.",
        workspace.display()
    )]
    InUse { workspace: PathBuf },
    #[error(
        "{holder} is working alone in workspace '{}'. Try again when it has finished.",
        workspace.display()
    )]
    Busy { workspace: PathBuf, holder: String },
    #[error("cannot lock workspace '{}': {source}", workspace.display())]
    Fs {
        workspace: PathBuf,
        source: FsConfinementError,
    },
}

/// The mains of this process, which share one hold: the desktop app may open its own workspace
/// again.
static MAINS: Mutex<Option<HashMap<PathBuf, Weak<Held>>>> = Mutex::new(None);

/// Enter the workspace in `dir` as `entry`, creating the folder if needed. `program` names this
/// process to whoever is refused.
///
/// # Errors
/// [`WorkspaceLockError::Held`] while another process is the main,
/// [`WorkspaceLockError::InUse`] when `entry` is [`Entry::Alone`] and guests are there, and
/// [`WorkspaceLockError::Busy`] when a guest waited in vain.
pub fn lock_workspace(
    dir: &Path,
    program: &str,
    entry: Entry,
) -> Result<WorkspaceHold, WorkspaceLockError> {
    let fs = |source: FsConfinementError| WorkspaceLockError::Fs {
        workspace: dir.to_path_buf(),
        source,
    };
    std::fs::create_dir_all(dir).map_err(|e| fs(e.into()))?;
    let key = dir.canonicalize().map_err(|e| fs(e.into()))?;
    if entry != Entry::Main {
        return take(dir, &key, program, entry).map(|held| WorkspaceHold(Arc::new(held)));
    }
    let mut mains = MAINS.lock().unwrap_or_else(PoisonError::into_inner);
    let mains = mains.get_or_insert_default();
    if let Some(held) = mains.get(&key).and_then(Weak::upgrade) {
        return Ok(WorkspaceHold(held));
    }
    let held = Arc::new(take(dir, &key, program, entry)?);
    mains.insert(key, Arc::downgrade(&held));
    Ok(WorkspaceHold(held))
}

/// Take the locks of `entry`, as a process of its own would.
fn take(dir: &Path, key: &Path, program: &str, entry: Entry) -> Result<Held, WorkspaceLockError> {
    let workspace = dir.to_path_buf();
    let fs = |source: FsConfinementError| WorkspaceLockError::Fs {
        workspace: dir.to_path_buf(),
        source,
    };
    let busy = |e: &FsConfinementError| matches!(e, FsConfinementError::Io(e) if e.kind() == io::ErrorKind::WouldBlock);
    let root = WorkspaceRoot::open(key).map_err(fs)?;
    let holder = || {
        let holder = root.read_to_string(WRITER_HOLDER_FILE).unwrap_or_default();
        let mut lines = holder.lines();
        lines.next().zip(lines.next()).map_or_else(
            || "another process".to_string(),
            |(name, pid)| format!("{name} (pid {pid})"),
        )
    };
    if entry == Entry::Guest {
        return match root.lock_shared(GUEST_LOCK_FILE, GUEST_WAIT) {
            Ok(guests) => Ok(Held {
                guests,
                _writer: None,
                alone: AtomicBool::new(false),
                workspace,
            }),
            Err(e) if busy(&e) => Err(WorkspaceLockError::Busy {
                holder: holder(),
                workspace,
            }),
            Err(e) => Err(fs(e)),
        };
    }
    let writer = match root.lock_exclusive(WRITER_LOCK_FILE, WAIT) {
        Ok(lock) => lock,
        Err(e) if busy(&e) => {
            return Err(WorkspaceLockError::Held {
                holder: holder(),
                workspace,
            });
        }
        Err(e) => return Err(fs(e)),
    };
    let me = format!("{program}\n{}\n", std::process::id());
    root.write_private_atomic(WRITER_HOLDER_FILE, me.as_bytes())
        .map_err(fs)?;
    let wait = if entry == Entry::Alone {
        WAIT
    } else {
        Duration::ZERO
    };
    let (guests, alone) = match root.lock_exclusive(GUEST_LOCK_FILE, wait) {
        Ok(lock) => (lock, true),
        Err(e) if busy(&e) && entry == Entry::Main => {
            (root.lock_shared(GUEST_LOCK_FILE, WAIT).map_err(fs)?, false)
        }
        Err(e) if busy(&e) => return Err(WorkspaceLockError::InUse { workspace }),
        Err(e) => return Err(fs(e)),
    };
    Ok(Held {
        guests,
        _writer: Some(writer),
        alone: AtomicBool::new(alone),
        workspace,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A hold as another process would take it: nothing of this one is shared with it.
    fn enter(dir: &Path, entry: Entry) -> Result<WorkspaceHold, WorkspaceLockError> {
        take(dir, dir, "a test", entry).map(|held| WorkspaceHold(Arc::new(held)))
    }

    #[test]
    fn guests_sit_beside_one_main_and_keep_out_whoever_works_alone() -> TestResult {
        let dir = tempfile::tempdir()?;
        let dir = dir.path();
        let first = enter(dir, Entry::Guest)?;
        let second = enter(dir, Entry::Guest)?;
        let main = enter(dir, Entry::Main)?;
        assert!(!main.is_alone(), "guests are there");
        assert!(matches!(
            enter(dir, Entry::Main),
            Err(WorkspaceLockError::Held { .. })
        ));
        drop(main);
        assert!(matches!(
            enter(dir, Entry::Alone),
            Err(WorkspaceLockError::InUse { .. })
        ));
        drop((first, second));
        let alone = enter(dir, Entry::Alone)?;
        assert!(alone.is_alone());
        Ok(())
    }

    #[test]
    fn a_main_lets_guests_in_once_it_is_ready() -> TestResult {
        let dir = tempfile::tempdir()?;
        let dir = dir.path().to_path_buf();
        let main = enter(&dir, Entry::Main)?;
        assert!(main.is_alone());
        let arriving = std::thread::spawn({
            let dir = dir.clone();
            move || enter(&dir, Entry::Guest).map(drop)
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!arriving.is_finished(), "the guest waits for the main");
        main.let_guests_in()?;
        arriving.join().map_err(|_| "the guest panicked")??;
        // The guest that stays outlives the main.
        let guest = enter(&dir, Entry::Guest)?;
        drop(main);
        let next = enter(&dir, Entry::Main)?;
        assert!(!next.is_alone());
        drop(guest);
        Ok(())
    }
}

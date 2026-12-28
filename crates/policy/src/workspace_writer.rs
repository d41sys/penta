//! Which process may write a workspace.
//!
//! The desktop app and every CLI command that changes a workspace hold its writer lock for as
//! long as they may write. Commands that only read open the database read-only and take no
//! lock, and neither does the daemon, which does not write the workspace. The lock is per process: acquiring it again where it is already held shares it.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::fs_root::{FsConfinementError, WorkspaceLock, WorkspaceRoot};

/// The file the writer locks, in the workspace folder.
pub const WRITER_LOCK_FILE: &str = ".penta-writer.lock";
/// Who holds it: program, process id and delegation token, one per line. A file of its own, as
/// a locked file cannot be read on every platform.
const WRITER_HOLDER_FILE: &str = ".penta-writer.holder";

/// The environment variable a lock holder gives a helper it starts (the MCP server of an agent
/// session), so the helper writes under its parent's lock instead of being refused.
pub const WRITER_OWNER_ENV: &str = "PENTA_WORKSPACE_OWNER";

/// How long a taken lock may still be on its way out (another thread closing it).
const WAIT: Duration = Duration::from_millis(250);

/// Writing a workspace; the lock is let go when the last clone in the process is dropped.
#[derive(Debug, Clone)]
pub struct WorkspaceWriter(Arc<Held>);

#[derive(Debug)]
struct Held {
    token: String,
    /// `None` for a helper writing under its parent's lock.
    _lock: Option<WorkspaceLock>,
}

impl WorkspaceWriter {
    /// What a helper started by this process is given in [`WRITER_OWNER_ENV`].
    #[must_use]
    pub fn delegation_token(&self) -> &str {
        &self.0.token
    }
}

#[derive(Debug, Error)]
pub enum WriterLockError {
    #[error(
        "workspace '{}' is already open for writing by {holder}. Close it, or run a command that \
         only reads (search, export, verify-integrity, doctor).",
        workspace.display()
    )]
    Held { workspace: PathBuf, holder: String },
    #[error("cannot lock workspace '{}': {source}", workspace.display())]
    Fs {
        workspace: PathBuf,
        source: FsConfinementError,
    },
}

static HELD: Mutex<Option<HashMap<PathBuf, Weak<Held>>>> = Mutex::new(None);

/// Become the writer of the workspace in `dir`, creating the folder if needed. `program` names
/// this process to whoever is refused. `delegated` is the [`WRITER_OWNER_ENV`] value a helper
/// was started with: when it matches the holder, the helper shares the holder's right to write.
///
/// # Errors
/// [`WriterLockError::Held`] while another process is the writer.
pub fn lock_workspace_writer(
    dir: &Path,
    program: &str,
    delegated: Option<&str>,
) -> Result<WorkspaceWriter, WriterLockError> {
    let fs = |source: FsConfinementError| WriterLockError::Fs {
        workspace: dir.to_path_buf(),
        source,
    };
    std::fs::create_dir_all(dir).map_err(|e| fs(e.into()))?;
    let key = dir.canonicalize().map_err(|e| fs(e.into()))?;
    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    let held = held.get_or_insert_default();
    if let Some(writer) = held.get(&key).and_then(Weak::upgrade) {
        return Ok(WorkspaceWriter(writer));
    }
    let root = WorkspaceRoot::open(&key).map_err(fs)?;
    let (token, lock) = match root.lock_exclusive(WRITER_LOCK_FILE, WAIT) {
        Ok(lock) => {
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let token = format!("{pid}-{nanos}");
            root.write_private_atomic(
                WRITER_HOLDER_FILE,
                format!("{program}\n{pid}\n{token}\n").as_bytes(),
            )
            .map_err(fs)?;
            (token, Some(lock))
        }
        Err(FsConfinementError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {
            let holder = root.read_to_string(WRITER_HOLDER_FILE).unwrap_or_default();
            let mut lines = holder.lines();
            let (name, pid, token) = (lines.next(), lines.next(), lines.next());
            match token.filter(|token| delegated == Some(*token)) {
                Some(token) => (token.to_string(), None),
                None => {
                    return Err(WriterLockError::Held {
                        workspace: dir.to_path_buf(),
                        holder: name.zip(pid).map_or_else(
                            || "another process".to_string(),
                            |(name, pid)| format!("{name} (pid {pid})"),
                        ),
                    });
                }
            }
        }
        Err(source) => return Err(fs(source)),
    };
    let writer = Arc::new(Held { token, _lock: lock });
    held.insert(key, Arc::downgrade(&writer));
    Ok(WorkspaceWriter(writer))
}

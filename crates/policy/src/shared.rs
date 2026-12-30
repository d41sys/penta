//! What the processes of one workspace share about the hosts they send to, with no daemon: a
//! folder of small files in the workspace. A host's pacing state is read, changed and written
//! under an operating system lock of its file; what a process holds (a request in flight, a
//! lease) is such a lock, so a process that dies lets go. Only host names are in the folder,
//! as file names, and nothing but times and counts in the files. A listener of the workspace
//! says where it is by the name of an empty file it holds the lock of.

use std::fs::{File, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::fs_root::WorkspaceRoot;

/// The folder in the workspace.
const DIR: &str = ".penta-pace";
/// A state file longer than this is not one that was written here.
const MAX_STATE_BYTES: u64 = 64 * 1024;
/// How long a process waits for another to finish reading and writing a host's state.
const LOCK_WAIT: Duration = Duration::from_millis(250);
/// Longest host part of a file name. Hosts that agree this far share one state.
const MAX_NAME: usize = 200;

/// The shared folder of one workspace.
#[derive(Debug)]
pub(crate) struct SharedDir {
    root: io::Result<WorkspaceRoot>,
    /// Whether it has been said that sharing does not work.
    said: AtomicBool,
}

/// A listener's word that it is at an address, good for as long as this lives.
#[derive(Debug)]
pub struct ListenerNote {
    _lock: File,
}

/// Say that a listener of `workspace` is at `addr`. The operating system takes the word back
/// when the process ends.
///
/// # Errors
/// The note cannot be written or held.
pub fn announce_listener(workspace: &Path, addr: SocketAddr) -> io::Result<ListenerNote> {
    let dir = SharedDir::of(workspace);
    // An IPv6 address holds colons, which not every file system takes.
    let ip = addr.ip().to_string().replace(':', "_");
    let file = dir.open(&format!("listen-{}-{ip}", addr.port()))?;
    // Who asks whether it lives holds it for a moment.
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(ListenerNote { _lock: file }),
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) if started.elapsed() < LOCK_WAIT => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TryLockError::WouldBlock) => return Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// The addresses at `port` of the listeners of `workspace` that live now.
#[must_use]
pub fn live_listeners(workspace: &Path, port: u16) -> Vec<IpAddr> {
    let prefix = format!("listen-{port}-");
    let dir = workspace.join(DIR);
    // A link here would lend this workspace the listeners of another.
    if !std::fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let ip = name.to_str()?.strip_prefix(&prefix)?.replace('_', ":");
            let ip = ip.parse().ok()?;
            // Opening a pipe would wait for its writer; a link leads out of the workspace.
            if !entry.file_type().ok()?.is_file() {
                return None;
            }
            let file = File::open(entry.path()).ok()?;
            match file.try_lock_shared() {
                Err(TryLockError::WouldBlock) => Some(ip),
                _ => None,
            }
        })
        .collect()
}

/// Unix time, the one clock the processes have in common.
pub(crate) fn unix_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

impl SharedDir {
    pub(crate) fn of(workspace: &Path) -> Arc<Self> {
        let dir = workspace.join(DIR);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // Already there, or a folder that cannot be written: opening its files tells.
        let _ = builder.create(&dir);
        Arc::new(Self {
            root: WorkspaceRoot::open(workspace).map_err(io::Error::other),
            said: AtomicBool::new(false),
        })
    }

    /// The lock file `kind` of `host`, made when missing, owner only.
    pub(crate) fn file(&self, host: &str, kind: &str) -> io::Result<File> {
        let name: String = host
            .chars()
            .take(MAX_NAME)
            .map(|c| match c {
                'a'..='z' | '0'..='9' | '.' | '-' | '_' => c,
                _ => '_',
            })
            .collect();
        self.open(&format!("h-{name}.{kind}"))
    }

    fn open(&self, name: &str) -> io::Result<File> {
        let root = self
            .root
            .as_ref()
            .map_err(|e| io::Error::new(e.kind(), e.to_string()))?;
        root.open_lock_file(Path::new(DIR).join(name))
            .map_err(io::Error::other)
    }

    /// Say once that sharing does not work.
    pub(crate) fn fault(&self, why: &dyn std::fmt::Display) {
        if !self.said.swap(true, Ordering::Relaxed) {
            eprintln!(
                "penta: the pace shared with other processes of this workspace cannot be used \
                 ({why}); this process goes by what it knows itself"
            );
        }
    }

    /// The stored state of `host`, locked until dropped.
    pub(crate) fn state(&self, host: &str) -> io::Result<State> {
        let file = self.file(host, "state")?;
        let started = Instant::now();
        let mut pause = Duration::from_micros(20);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(State(file)),
                Err(TryLockError::Error(e)) => return Err(e),
                Err(TryLockError::WouldBlock) if started.elapsed() < LOCK_WAIT => {
                    std::thread::sleep(pause);
                    pause = (pause * 2).min(Duration::from_millis(1));
                }
                Err(TryLockError::WouldBlock) => return Err(io::ErrorKind::WouldBlock.into()),
            }
        }
    }
}

/// One host's state file, under its lock.
pub(crate) struct State(File);

impl State {
    /// `Ok(None)` is a file nothing was written to yet.
    pub(crate) fn read<S: DeserializeOwned>(&mut self) -> io::Result<Option<S>> {
        let mut text = Vec::with_capacity(1024);
        self.0.seek(SeekFrom::Start(0))?;
        Read::by_ref(&mut self.0)
            .take(MAX_STATE_BYTES)
            .read_to_end(&mut text)?;
        if text.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&text)
            .map(Some)
            .map_err(io::Error::from)
    }

    /// In place and without `fsync`: a state lost or cut short costs only what it said.
    pub(crate) fn write<S: Serialize>(&mut self, state: &S) -> io::Result<()> {
        let text = serde_json::to_vec(state)?;
        self.0.seek(SeekFrom::Start(0))?;
        self.0.write_all(&text)?;
        self.0.set_len(text.len() as u64)
    }
}

/// Room for one more request in flight: the lock of one of `slots` files of `host`, or `None`
/// while all of them are taken.
pub(crate) fn try_slot(dir: &SharedDir, host: &str, slots: usize) -> io::Result<Option<File>> {
    for n in 0..slots {
        let file = dir.file(host, &format!("slot{n}"))?;
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
    Ok(None)
}

//! Capability-based workspace filesystem confinement via `cap-std` (anti-symlink & anti-traversal).

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

use cap_fs_ext::MetadataExt;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use thiserror::Error;

/// Maximum byte size permitted when reading a workspace file into memory (16 MiB).
pub const MAX_WORKSPACE_READ_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum FsConfinementError {
    #[error("path escapes workspace root or is invalid: '{path}'")]
    EscapeBlocked { path: String },
    #[error("file '{path}' exceeds maximum read limit of {limit} bytes")]
    TooLarge { path: String, limit: u64 },
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
}

/// Create the folder `dir` (and its parents) and make it readable by its owner only.
///
/// # Errors
/// The folder cannot be created or its permissions set.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    restrict_to_owner(dir)
}

/// Let only the owner use `path`: `0o700` for a folder and `0o600` for a file on Unix. On
/// Windows the access list is replaced by one full-control entry for the current user, which a
/// folder passes on to what is created in it.
///
/// # Errors
/// The permissions cannot be set.
#[cfg(unix)]
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)?;
    let mode = if meta.is_dir() { 0o700 } else { 0o600 };
    if meta.permissions().mode() & 0o7777 == mode {
        return Ok(());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(windows)]
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    let var = |name: &str| std::env::var(name).map_err(io::Error::other);
    let user = format!("{}\\{}", var("USERDOMAIN")?, var("USERNAME")?);
    let rights = if std::fs::metadata(path)?.is_dir() {
        "(OI)(CI)F"
    } else {
        "F"
    };
    // By full path: a same-named program on PATH or in the working folder is not run.
    let icacls = Path::new(&var("SystemRoot")?).join("System32\\icacls.exe");
    let out = std::process::Command::new(icacls)
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("{user}:{rights}"))
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "icacls could not restrict '{}': {}",
            path.display(),
            String::from_utf8_lossy(&out.stdout).trim()
        )))
    }
}

/// Why [`open_picked_file`] or [`read_picked_file`] refused a file the user picked.
#[derive(Debug, Error)]
pub enum PickedFileError {
    #[error("'{0}' is not an absolute path; pick the file with the file panel")]
    NotAbsolute(String),
    #[error("'{0}' is a symbolic link; pick the file it points to")]
    Symlink(String),
    #[error("'{0}' is a folder; pick a file inside it")]
    Directory(String),
    #[error("'{0}' is not a regular file (it is a pipe, socket or device)")]
    NotRegular(String),
    #[error("'{path}' is {size} bytes; files over {limit} bytes are not opened")]
    TooLarge { path: String, size: u64, limit: u64 },
    #[error("cannot read '{path}': {source}")]
    Io { path: String, source: io::Error },
}

/// Opens a file the user picked with the native file panel or dropped on a pane, wherever it
/// lies: the explicit choice is the authority, so the workspace root does not confine it. It is
/// read-only (never executed, never written), and refused unless it is:
/// - an absolute path with a file name;
/// - not a symbolic link in its last component (the folders above it may be links: `/tmp` is
///   one on macOS). The file is opened with `O_NOFOLLOW` as well, so a link swapped in after the
///   check is refused too (the open is made with no-follow on the last component, then the
///   handle is checked again);
/// - a regular file: a folder, pipe, socket or device is refused before it is opened, and again
///   on the open handle.
///
/// It is for a file read piece by piece, of any size; [`read_picked_file`] reads a whole one.
pub fn open_picked_file(path: &Path) -> Result<std::fs::File, PickedFileError> {
    let shown = path.display().to_string();
    let io_err = |source: io::Error| PickedFileError::Io {
        path: shown.clone(),
        source,
    };
    if !path.is_absolute() {
        return Err(PickedFileError::NotAbsolute(shown));
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(PickedFileError::Directory(shown));
    };
    let dir = Dir::open_ambient_dir(parent, ambient_authority()).map_err(io_err)?;
    let kind = |meta: &cap_std::fs::Metadata| {
        if meta.is_symlink() {
            Some(PickedFileError::Symlink(shown.clone()))
        } else if meta.is_dir() {
            Some(PickedFileError::Directory(shown.clone()))
        } else if !meta.is_file() {
            Some(PickedFileError::NotRegular(shown.clone()))
        } else {
            None
        }
    };
    if let Some(refused) = kind(&dir.symlink_metadata(name).map_err(io_err)?) {
        return Err(refused);
    }
    let file = dir.open_with(name, &picked_options()).map_err(|e| {
        // A link put in place after the check above: `O_NOFOLLOW` fails the open.
        match dir.symlink_metadata(name) {
            Ok(meta) if meta.is_symlink() => PickedFileError::Symlink(shown.clone()),
            _ => io_err(e),
        }
    })?;
    if let Some(refused) = kind(&file.metadata().map_err(io_err)?) {
        return Err(refused);
    }
    Ok(file.into_std())
}

/// Reads a file the user picked, which [`open_picked_file`] has to open, and refuses one longer
/// than `max_bytes`: the size is read from the open handle before any byte is, and the read
/// stops one byte past the cap if the file grew.
///
/// The whole file is read into memory: call it off the UI thread.
pub fn read_picked_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, PickedFileError> {
    let file = open_picked_file(path)?;
    let shown = path.display().to_string();
    let io_err = |source: io::Error| PickedFileError::Io {
        path: shown.clone(),
        source,
    };
    let meta = file.metadata().map_err(io_err)?;
    if meta.len() > max_bytes {
        return Err(PickedFileError::TooLarge {
            path: shown,
            size: meta.len(),
            limit: max_bytes,
        });
    }
    let mut bytes = Vec::new();
    let reserve = usize::try_from(meta.len().saturating_add(1)).unwrap_or(usize::MAX);
    bytes
        .try_reserve_exact(reserve)
        .map_err(|e| io_err(io::Error::new(io::ErrorKind::OutOfMemory, e)))?;
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read > max_bytes {
        return Err(PickedFileError::TooLarge {
            path: shown,
            size: read,
            limit: max_bytes,
        });
    }
    Ok(bytes)
}

/// Read-only, never following a link in the last component, never blocking on a pipe, never
/// taking a terminal.
///
/// The no-follow is cap-std's own `follow` option, not a raw `O_NOFOLLOW` in `custom_flags`:
/// where `openat2` is missing (macOS) cap-primitives resolves the path itself
/// (`fs/manually/open.rs`), opens every component with no-follow, and on `ELOOP` for the last
/// one reads the link and follows it unless `options.follow` is `No`. A custom flag does not
/// set that field, so it would not stop the follow. The crate that exposes the option under a
/// stable name, `cap-fs-ext`, is not in the lock file; `_cap_fs_ext_follow` is the hook it
/// calls.
fn picked_options() -> cap_std::fs::OpenOptions {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    options._cap_fs_ext_follow(cap_primitives::fs::FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        let flags = rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOCTTY;
        options.custom_flags(i32::try_from(flags.bits()).unwrap_or(0));
    }
    options
}

/// What a directory entry is. Symlinks are never reported: [`WorkspaceRoot::read_dir`] skips them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
}

/// One entry of a workspace directory, as [`WorkspaceRoot::read_dir`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// The entry's own name (one path segment, UTF-8).
    pub name: String,
    pub kind: EntryKind,
    /// The file's size in bytes; 0 for a directory.
    pub len: u64,
}

/// Workspace-anchored filesystem capability that refuses `../` and symlink escapes across OSes.
#[derive(Debug)]
pub struct WorkspaceRoot {
    dir: Dir,
}

impl WorkspaceRoot {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, FsConfinementError> {
        let dir = Dir::open_ambient_dir(root.as_ref(), ambient_authority())?;
        Ok(Self { dir })
    }

    pub fn read_to_string(&self, rel_path: impl AsRef<Path>) -> Result<String, FsConfinementError> {
        self.read_to_string_with_limit(rel_path.as_ref(), MAX_WORKSPACE_READ_BYTES)
    }

    fn read_to_string_with_limit(
        &self,
        rel: &Path,
        max_bytes: u64,
    ) -> Result<String, FsConfinementError> {
        let bytes = self.read_bytes(rel, max_bytes)?;
        String::from_utf8(bytes)
            .map_err(|e| FsConfinementError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))
    }

    /// Reads the file `rel` as bytes, at most `max_bytes` of them (a longer file is `TooLarge`,
    /// read no further than one byte past the cap). The same confinement as
    /// [`WorkspaceRoot::read_to_string`]: `..`, absolute and empty paths are refused, and a
    /// symlink is followed only while its target stays inside the root (cap-std resolves it
    /// beneath the root; a link out of it is `EscapeBlocked`).
    pub fn read_bytes(
        &self,
        rel_path: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Vec<u8>, FsConfinementError> {
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        let file = self
            .dir
            .open_with(rel, &read_options(false))
            .map_err(|e| map_escape(rel, e))?;
        require_regular(&file, rel)?;
        read_capped(file, rel, max_bytes)
    }

    /// Reads the first `max_bytes` bytes of the file `rel`, however long it is. The same
    /// confinement as [`Self::read_bytes`]; a longer file is not an error, only cut.
    pub fn read_head(
        &self,
        rel_path: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Vec<u8>, FsConfinementError> {
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        let file = self
            .dir
            .open_with(rel, &read_options(false))
            .map_err(|e| map_escape(rel, e))?;
        require_regular(&file, rel)?;
        let mut bytes = Vec::new();
        file.take(max_bytes).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Reads the regular file `rel` like [`Self::read_bytes`], but follows no symlink at all:
    /// every folder on the way is opened one component at a time without following links, the
    /// name itself may be no link, and a file with more than one hard link is refused (a link
    /// made inside the root to a file elsewhere would otherwise be read). For folders a
    /// process that is still running can write to, such as a tool's run folder.
    pub fn read_bytes_no_links(
        &self,
        rel_path: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Vec<u8>, FsConfinementError> {
        self.read_no_links_with_owner(rel_path, max_bytes)
            .map(|(bytes, _)| bytes)
    }

    /// [`Self::read_bytes_no_links`], with the user who owns the file read, taken from the open
    /// handle; `None` where files have no owner.
    pub fn read_no_links_with_owner(
        &self,
        rel_path: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, Option<u32>), FsConfinementError> {
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        let blocked = || FsConfinementError::EscapeBlocked {
            path: rel.display().to_string(),
        };
        let name = rel.file_name().ok_or_else(blocked)?;
        let opened;
        let parent = match rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            None => &self.dir,
            Some(parent) => {
                opened = self.open_dir_no_links(parent)?;
                &opened
            }
        };
        let file = open_named(parent, name, rel, || {})?;
        #[cfg(unix)]
        let owner = Some(cap_std::fs::MetadataExt::uid(&file.metadata()?));
        #[cfg(not(unix))]
        let owner = None;
        Ok((read_capped(file, rel, max_bytes)?, owner))
    }

    /// Removes the empty directory `rel`. Refuses a symlink and a path with a symlink among its
    /// parents; a directory that is not empty is left alone (`Io`).
    pub fn remove_empty_dir(&self, rel_path: impl AsRef<Path>) -> Result<(), FsConfinementError> {
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        let blocked = || FsConfinementError::EscapeBlocked {
            path: rel.display().to_string(),
        };
        let name = rel.file_name().ok_or_else(blocked)?;
        let opened;
        let parent = match rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            None => &self.dir,
            Some(parent) => {
                opened = self.open_dir_no_links(parent)?;
                &opened
            }
        };
        let meta = parent
            .symlink_metadata(name)
            .map_err(|e| map_escape(rel, e))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(blocked());
        }
        parent.remove_dir(name).map_err(|e| map_escape(rel, e))
    }
}

/// Read-only open options that never block on a FIFO or device (`O_NONBLOCK`), and with
/// `no_follow` also refuse a symlink as the final component (`O_NOFOLLOW`).
fn read_options(no_follow: bool) -> cap_std::fs::OpenOptions {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        let mut flags = rustix::fs::OFlags::NONBLOCK;
        if no_follow {
            flags |= rustix::fs::OFlags::NOFOLLOW;
        }
        options.custom_flags(i32::try_from(flags.bits()).unwrap_or(0));
    }
    #[cfg(not(unix))]
    let _ = no_follow;
    options
}

/// The open file's metadata when it is a regular file; a FIFO, device or directory is refused.
fn require_regular(
    file: &cap_std::fs::File,
    rel: &Path,
) -> Result<cap_std::fs::Metadata, FsConfinementError> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(FsConfinementError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", rel.display()),
        )));
    }
    Ok(meta)
}

/// The user this process acts as (its effective uid); `None` where files have no owner.
#[must_use]
pub fn effective_user() -> Option<u32> {
    #[cfg(unix)]
    return Some(rustix::process::geteuid().as_raw());
    #[cfg(not(unix))]
    return None;
}

/// Open the regular file `name` of `parent` that is no link and has no other name. The confined
/// open resolves a link inside the root by itself, whatever flag it is given, so the file opened
/// has to be the one the name itself stood for. A file replaced between the two looks is looked
/// at once more. `looked` runs between them.
fn open_named(
    parent: &Dir,
    name: &std::ffi::OsStr,
    rel: &Path,
    mut looked: impl FnMut(),
) -> Result<cap_std::fs::File, FsConfinementError> {
    let blocked = || FsConfinementError::EscapeBlocked {
        path: rel.display().to_string(),
    };
    for _ in 0..2 {
        let named = parent
            .symlink_metadata(name)
            .map_err(|e| map_escape(rel, e))?;
        if named.is_symlink() {
            return Err(blocked());
        }
        looked();
        let file = parent
            .open_with(name, &read_options(true))
            .map_err(|e| map_escape(rel, e))?;
        let meta = require_regular(&file, rel)?;
        if (meta.dev(), meta.ino()) == (named.dev(), named.ino()) {
            if meta.nlink() > 1 {
                return Err(blocked());
            }
            return Ok(file);
        }
    }
    Err(blocked())
}

/// Reads `file` to the end, refusing it as `TooLarge` once it passes `max_bytes`.
fn read_capped(
    file: cap_std::fs::File,
    rel: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, FsConfinementError> {
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        let n = limited.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..n]);
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(FsConfinementError::TooLarge {
                path: rel.display().to_string(),
                limit: max_bytes,
            });
        }
    }
    Ok(bytes)
}

impl WorkspaceRoot {
    pub fn write_bytes(
        &self,
        rel_path: impl AsRef<Path>,
        data: &[u8],
    ) -> Result<(), FsConfinementError> {
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            self.dir
                .create_dir_all(parent)
                .map_err(|e| map_escape(rel, e))?;
        }
        self.dir.write(rel, data).map_err(|e| map_escape(rel, e))?;
        Ok(())
    }

    /// Opens the directory `rel` one component at a time, refusing any component that is a
    /// symlink (also one that points inside the root: a link named `x` to `blobs` must not make
    /// `x/…` a second name for `blobs/…`). The directory opened must be the one that was
    /// checked: a link swapped in between the two is refused as well.
    fn open_dir_no_links(&self, rel: &Path) -> Result<Dir, FsConfinementError> {
        let blocked = || FsConfinementError::EscapeBlocked {
            path: rel.display().to_string(),
        };
        let mut dir = self.dir.try_clone()?;
        for comp in rel.components() {
            let Component::Normal(name) = comp else {
                return Err(blocked());
            };
            let meta = dir.symlink_metadata(name).map_err(|e| map_escape(rel, e))?;
            if meta.file_type().is_symlink() {
                return Err(blocked());
            }
            if !meta.is_dir() {
                return Err(FsConfinementError::Io(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("'{}' is not a directory", rel.display()),
                )));
            }
            let opened = dir.open_dir(name).map_err(|e| map_escape(rel, e))?;
            let now = opened.dir_metadata()?;
            if (now.dev(), now.ino()) != (meta.dev(), meta.ino()) {
                return Err(blocked());
            }
            dir = opened;
        }
        Ok(dir)
    }

    /// Lists the directory `rel` (`None`: the workspace root) without following symlinks: a
    /// symlink is not listed, and no component of `rel` may be one. Reads at most `max_entries`
    /// entries, in the directory's own order, so a huge directory costs a bounded amount.
    /// Entries whose names are not UTF-8 are skipped (they cannot be named back as a path), as
    /// is one that goes away while the directory is read.
    pub fn read_dir(
        &self,
        rel: Option<&Path>,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>, FsConfinementError> {
        let opened;
        let dir = match rel {
            None => &self.dir,
            Some(rel) => {
                validate_relative(rel)?;
                opened = self.open_dir_no_links(rel)?;
                &opened
            }
        };
        let gone = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
        let mut out = Vec::new();
        for entry in dir.entries()?.take(max_entries) {
            let entry = entry?;
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(e) if gone(&e) => continue,
                Err(e) => return Err(e.into()),
            };
            let kind = if file_type.is_symlink() {
                continue;
            } else if file_type.is_dir() {
                EntryKind::Dir
            } else if file_type.is_file() {
                EntryKind::File
            } else {
                continue;
            };
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let len = match kind {
                EntryKind::File => match entry.metadata() {
                    Ok(meta) => meta.len(),
                    Err(e) if gone(&e) => continue,
                    Err(e) => return Err(e.into()),
                },
                EntryKind::Dir => 0,
            };
            out.push(DirEntry { name, kind, len });
        }
        Ok(out)
    }

    /// Removes the regular file `rel`. Refuses a directory, a symlink (the link itself is not
    /// removed through the workspace either) and a path with a symlink among its parents. A
    /// missing file is `Io(NotFound)`.
    pub fn remove_file(&self, rel_path: impl AsRef<Path>) -> Result<(), FsConfinementError> {
        let rel = rel_path.as_ref();
        validate_relative(rel)?;
        let blocked = || FsConfinementError::EscapeBlocked {
            path: rel.display().to_string(),
        };
        let name = rel.file_name().ok_or_else(blocked)?;
        let opened;
        let parent = match rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            None => &self.dir,
            Some(parent) => {
                opened = self.open_dir_no_links(parent)?;
                &opened
            }
        };
        let meta = parent
            .symlink_metadata(name)
            .map_err(|e| map_escape(rel, e))?;
        if meta.file_type().is_symlink() {
            return Err(blocked());
        }
        if !meta.is_file() {
            return Err(FsConfinementError::Io(io::Error::new(
                io::ErrorKind::IsADirectory,
                format!("'{}' is not a regular file", rel.display()),
            )));
        }
        parent.remove_file(name).map_err(|e| map_escape(rel, e))
    }

    /// Like [`Self::write_bytes`], but readers never see a partly written file: the data goes to
    /// a temporary sibling that is then renamed over `rel_path`.
    pub fn write_bytes_atomic(
        &self,
        rel_path: impl AsRef<Path>,
        data: &[u8],
    ) -> Result<(), FsConfinementError> {
        self.write_atomic(rel_path.as_ref(), data, false)
    }

    /// [`Self::write_bytes_atomic`] for a file only its owner may read or write (`0o600` on
    /// Unix): the file replaced has that mode whatever the one before had.
    pub fn write_private_atomic(
        &self,
        rel_path: impl AsRef<Path>,
        data: &[u8],
    ) -> Result<(), FsConfinementError> {
        self.write_atomic(rel_path.as_ref(), data, true)
    }

    fn write_atomic(
        &self,
        rel: &Path,
        data: &[u8],
        private: bool,
    ) -> Result<(), FsConfinementError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        validate_relative(rel)?;
        let Some(name) = rel.file_name() else {
            return Err(FsConfinementError::EscapeBlocked {
                path: rel.display().to_string(),
            });
        };
        let tmp = rel.with_file_name(temp_name(name, SEQ.fetch_add(1, Ordering::Relaxed)));
        if private {
            self.write_new_private(&tmp, data)?;
        } else {
            self.write_bytes(&tmp, data)?;
        }
        self.dir.rename(&tmp, &self.dir, rel).map_err(|e| {
            let _ = self.dir.remove_file(&tmp);
            map_escape(rel, e)
        })
    }
}

/// The hidden name a file is written under before it replaces `name`. A name that already
/// starts with a dot keeps its own prefix, so whatever recognises the file recognises this too.
fn temp_name(name: &OsStr, seq: u64) -> OsString {
    let mut tmp = OsString::new();
    if !name.as_encoded_bytes().starts_with(b".") {
        tmp.push(".");
    }
    tmp.push(name);
    tmp.push(format!(".tmp-{}-{seq}", std::process::id()));
    tmp
}

/// An advisory lock on a workspace file, held until dropped
/// ([`WorkspaceRoot::lock_exclusive`], [`WorkspaceRoot::lock_shared`]).
#[derive(Debug)]
pub struct WorkspaceLock {
    file: std::fs::File,
}

impl WorkspaceLock {
    /// Turn an exclusive lock into a shared one. The two steps are not one, so the caller
    /// must keep others from taking it exclusively in between.
    pub(crate) fn share(&self) -> io::Result<()> {
        self.file.unlock()?;
        self.file.try_lock_shared().map_err(Into::into)
    }
}

impl WorkspaceRoot {
    /// Take an exclusive advisory lock (`flock`/`LockFileEx`) on the file `rel`, creating it
    /// empty when missing. Waits at most `wait` for any other holder, in this process or
    /// another, to let go, then fails with an [`io::ErrorKind::WouldBlock`] error saying the
    /// file is busy. The lock is released when the guard is dropped. The file itself is never written:
    /// it only names the lock. Confined like [`Self::write_bytes`]; a symlink as the final
    /// component is refused.
    pub fn lock_exclusive(
        &self,
        rel_path: impl AsRef<Path>,
        wait: std::time::Duration,
    ) -> Result<WorkspaceLock, FsConfinementError> {
        self.lock(rel_path.as_ref(), wait, false)
    }

    /// [`Self::lock_exclusive`], shared with every other shared holder.
    pub(crate) fn lock_shared(
        &self,
        rel_path: impl AsRef<Path>,
        wait: std::time::Duration,
    ) -> Result<WorkspaceLock, FsConfinementError> {
        self.lock(rel_path.as_ref(), wait, true)
    }

    /// The file `rel` as a lock is taken on: created empty and owner only when missing,
    /// confined like [`Self::write_bytes`], a symlink as the final component refused.
    pub(crate) fn open_lock_file(
        &self,
        rel: impl AsRef<Path>,
    ) -> Result<std::fs::File, FsConfinementError> {
        let rel = rel.as_ref();
        validate_relative(rel)?;
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            self.dir
                .create_dir_all(parent)
                .map_err(|e| map_escape(rel, e))?;
        }
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
            options.custom_flags(i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0));
        }
        // cap-std's confined open reports `NotFound` when another locker creates the same
        // file at that moment; the file then exists, so the next try opens it.
        let mut tries = 0;
        let file = loop {
            match self.dir.open_with(rel, &options) {
                Ok(file) => break file,
                Err(e) if e.kind() == io::ErrorKind::NotFound && tries < 8 => tries += 1,
                Err(e) => return Err(map_escape(rel, e)),
            }
        };
        require_regular(&file, rel)?;
        Ok(file.into_std())
    }

    fn lock(
        &self,
        rel: &Path,
        wait: std::time::Duration,
        shared: bool,
    ) -> Result<WorkspaceLock, FsConfinementError> {
        let file = self.open_lock_file(rel)?;
        let deadline = std::time::Instant::now() + wait;
        loop {
            let taken = if shared {
                file.try_lock_shared()
            } else {
                file.try_lock()
            };
            match taken {
                Ok(()) => return Ok(WorkspaceLock { file }),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "'{}' is busy: another writer has held it for more than {} ms",
                        rel.display(),
                        wait.as_millis()
                    ),
                )
                .into());
            }
            std::thread::sleep((deadline - now).min(std::time::Duration::from_millis(10)));
        }
    }
}

impl WorkspaceRoot {
    /// Create `rel` (which must not exist) owner-only and write `data` to it.
    fn write_new_private(&self, rel: &Path, data: &[u8]) -> Result<(), FsConfinementError> {
        use std::io::Write;
        validate_relative(rel)?;
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            self.dir
                .create_dir_all(parent)
                .map_err(|e| map_escape(rel, e))?;
        }
        let mut options = cap_std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = self
            .dir
            .open_with(rel, &options)
            .map_err(|e| map_escape(rel, e))?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }
}

fn validate_relative(path: &Path) -> Result<(), FsConfinementError> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(FsConfinementError::EscapeBlocked {
            path: path.display().to_string(),
        });
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(FsConfinementError::EscapeBlocked {
                    path: path.display().to_string(),
                });
            }
        }
    }
    if !has_normal {
        return Err(FsConfinementError::EscapeBlocked {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

fn map_escape(rel: &Path, err: io::Error) -> FsConfinementError {
    let msg = err.to_string().to_ascii_lowercase();
    let is_cap_escape = msg.contains("led outside")
        || msg.contains("escape")
        || (err.kind() == io::ErrorKind::PermissionDenied && err.raw_os_error().is_none());
    if is_cap_escape {
        FsConfinementError::EscapeBlocked {
            path: rel.display().to_string(),
        }
    } else {
        FsConfinementError::Io(err)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_file_replaced_while_it_is_opened_is_read_once_more() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("kept"), "first")?;
        let parent = super::Dir::open_ambient_dir(dir.path(), super::ambient_authority())?;
        let name = std::ffi::OsStr::new("kept");
        let replace = || {
            let next = dir.path().join("next");
            assert!(std::fs::write(&next, "second").is_ok());
            assert!(std::fs::rename(next, dir.path().join("kept")).is_ok());
        };

        let mut once = true;
        let opened = super::open_named(&parent, name, Path::new("kept"), || {
            if std::mem::take(&mut once) {
                replace();
            }
        });
        assert!(opened.is_ok(), "{:?}", opened.err());
        // One that never holds still is refused.
        let opened = super::open_named(&parent, name, Path::new("kept"), replace);
        assert!(opened.is_err());
        Ok(())
    }

    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn the_temporary_file_of_a_hidden_file_keeps_its_prefix() {
        let temp = |name: &str| {
            temp_name(OsStr::new(name), 7)
                .into_string()
                .unwrap_or_default()
        };
        assert!(temp(".penta-vault-x.json").starts_with(".penta-vault-x.json.tmp-"));
        assert!(temp("notes.md").starts_with(".notes.md.tmp-"));
    }

    fn unique_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("penta-fsroot-{label}-{nanos}-{seq}"))
    }

    #[test]
    fn read_head_cuts_a_long_file_and_keeps_the_confinement()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("head");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("long.txt"), "0123456789")?;
        let root = WorkspaceRoot::open(&dir)?;
        assert_eq!(root.read_head("long.txt", 4)?, b"0123");
        assert_eq!(root.read_head("long.txt", 99)?, b"0123456789");
        assert!(root.read_head("../long.txt", 4).is_err());
        assert!(root.read_head("/etc/hosts", 4).is_err());
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn private_atomic_write_is_owner_only_and_tightens_an_open_file()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_tmp("private");
        fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;
        let mode = |name: &str| -> std::io::Result<u32> {
            Ok(fs::metadata(dir.join(name))?.permissions().mode() & 0o777)
        };

        root.write_private_atomic("fresh.json", b"{}")?;
        assert_eq!(mode("fresh.json")?, 0o600);

        fs::write(dir.join("open.json"), b"old")?;
        fs::set_permissions(dir.join("open.json"), fs::Permissions::from_mode(0o644))?;
        root.write_private_atomic("open.json", b"new")?;
        assert_eq!(mode("open.json")?, 0o600);
        assert_eq!(fs::read(dir.join("open.json"))?, b"new");
        let leftovers = fs::read_dir(&dir)?.count();
        assert_eq!(leftovers, 2, "no temporary file is left behind");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn rejects_empty_dot_root_and_parent_traversal_paths() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = unique_tmp("validate");
        fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;

        for bad in [
            "",
            ".",
            "./notes.md",
            "/",
            "/etc/passwd",
            "../outside.txt",
            "a/../b",
        ] {
            assert!(
                matches!(
                    root.read_to_string(bad),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "expected EscapeBlocked for read '{bad}'"
            );
            assert!(
                matches!(
                    root.write_bytes(bad, b"x"),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "expected EscapeBlocked for write '{bad}'"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reads_never_block_on_a_fifo_and_the_no_link_read_refuses_links()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("special");
        let outside = unique_tmp("special-outside");
        fs::create_dir_all(dir.join("sub"))?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("secret"), b"secret")?;
        fs::write(dir.join("sub/plain.txt"), b"ok")?;
        let status = std::process::Command::new("mkfifo")
            .arg(dir.join("pipe"))
            .status()?;
        assert!(status.success());
        let root = WorkspaceRoot::open(&dir)?;

        // A FIFO with no writer is refused at once instead of hanging the reader.
        let (tx, rx) = std::sync::mpsc::channel();
        let fifo_root = WorkspaceRoot::open(&dir)?;
        std::thread::spawn(move || {
            let _ = tx.send((
                fifo_root.read_bytes("pipe", 64).is_err(),
                fifo_root.read_bytes_no_links("pipe", 64).is_err(),
            ));
        });
        let refused = rx.recv_timeout(std::time::Duration::from_secs(5))?;
        assert_eq!(refused, (true, true));

        assert_eq!(root.read_bytes_no_links("sub/plain.txt", 64)?, b"ok");
        // A hard link to a file elsewhere, a symlinked file and a symlinked folder are refused.
        fs::hard_link(outside.join("secret"), dir.join("hard"))?;
        std::os::unix::fs::symlink(outside.join("secret"), dir.join("soft"))?;
        std::os::unix::fs::symlink(&outside, dir.join("linked"))?;
        for rel in ["hard", "soft", "linked/secret"] {
            assert!(
                root.read_bytes_no_links(rel, 64).is_err(),
                "{rel} must be refused"
            );
        }

        // Only an empty real folder is removed.
        fs::create_dir_all(dir.join("empty"))?;
        root.remove_empty_dir("empty")?;
        assert!(!dir.join("empty").exists());
        assert!(root.remove_empty_dir("sub").is_err());
        assert!(root.remove_empty_dir("linked").is_err());
        assert!(outside.join("secret").exists());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }

    #[test]
    fn enforces_max_read_size_cap() -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("cap");
        fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;
        root.write_bytes("big.txt", &[b'A'; 128])?;

        assert_eq!(
            root.read_to_string_with_limit(Path::new("big.txt"), 128)?
                .len(),
            128
        );
        assert!(matches!(
            root.read_to_string_with_limit(Path::new("big.txt"), 64),
            Err(FsConfinementError::TooLarge { limit: 64, .. })
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn atomic_write_replaces_the_file_and_leaves_no_temporary()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("atomic");
        fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;
        root.write_bytes_atomic("sub/a.txt", b"one")?;
        root.write_bytes_atomic("sub/a.txt", b"two")?;
        assert_eq!(root.read_to_string("sub/a.txt")?, "two");
        assert_eq!(fs::read_dir(dir.join("sub"))?.count(), 1);
        assert!(matches!(
            root.write_bytes_atomic("../a.txt", b"x"),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn read_dir_lists_nested_dirs_and_remove_file_removes_only_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("list");
        fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;
        root.write_bytes("top.md", b"abc")?;
        root.write_bytes("reports/deep/a.txt", b"hello")?;

        let mut top = root.read_dir(None, usize::MAX)?;
        top.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(
            top,
            vec![
                DirEntry {
                    name: "reports".into(),
                    kind: EntryKind::Dir,
                    len: 0
                },
                DirEntry {
                    name: "top.md".into(),
                    kind: EntryKind::File,
                    len: 3
                },
            ]
        );
        assert_eq!(
            root.read_dir(Some(Path::new("reports/deep")), usize::MAX)?,
            vec![DirEntry {
                name: "a.txt".into(),
                kind: EntryKind::File,
                len: 5
            }]
        );
        assert!(matches!(
            root.read_dir(Some(Path::new("top.md")), usize::MAX),
            Err(FsConfinementError::Io(_))
        ));

        // A directory is not a file to remove.
        assert!(matches!(
            root.remove_file("reports/deep"),
            Err(FsConfinementError::Io(e)) if e.kind() == io::ErrorKind::IsADirectory
        ));
        assert!(dir.join("reports/deep").is_dir());

        root.remove_file("reports/deep/a.txt")?;
        assert!(!dir.join("reports/deep/a.txt").exists());
        assert!(matches!(
            root.remove_file("reports/deep/a.txt"),
            Err(FsConfinementError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));

        for bad in ["", ".", "/", "/etc/passwd", "../outside.txt", "a/../b"] {
            assert!(
                matches!(
                    root.read_dir(Some(Path::new(bad)), usize::MAX),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "expected EscapeBlocked for read_dir '{bad}'"
            );
            assert!(
                matches!(
                    root.remove_file(bad),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "expected EscapeBlocked for remove_file '{bad}'"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_out_of_the_root_are_not_listed_or_removable()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp("list-link");
        let outside = unique_tmp("list-outside");
        fs::create_dir_all(&dir)?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("secret.txt"), b"host-secret")?;
        symlink(&outside, dir.join("out"))?;
        symlink(outside.join("secret.txt"), dir.join("secret-link.txt"))?;
        fs::write(dir.join("real.txt"), b"x")?;

        let root = WorkspaceRoot::open(&dir)?;
        let names: Vec<String> = root
            .read_dir(None, usize::MAX)?
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["real.txt".to_string()]);
        assert!(root.read_dir(Some(Path::new("out")), usize::MAX).is_err());
        assert!(root.remove_file("out/secret.txt").is_err());
        assert!(matches!(
            root.remove_file("secret-link.txt"),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        assert!(outside.join("secret.txt").exists());
        assert!(fs::symlink_metadata(dir.join("secret-link.txt")).is_ok());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }

    /// A link that stays inside the root must not give a protected folder a second name.
    #[cfg(unix)]
    #[test]
    fn a_symlink_inside_the_root_is_no_second_name_for_a_folder()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp("inner-link");
        fs::create_dir_all(dir.join("blobs"))?;
        fs::create_dir_all(dir.join("notes"))?;
        fs::write(dir.join("blobs/evidence"), b"kept")?;
        symlink("blobs", dir.join("alias"))?;
        symlink(".", dir.join("here"))?;
        symlink("../blobs", dir.join("notes/up"))?;

        let root = WorkspaceRoot::open(&dir)?;
        for through in ["alias/evidence", "here/blobs/evidence", "notes/up/evidence"] {
            assert!(
                matches!(
                    root.remove_file(through),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "remove_file('{through}') went through a link"
            );
        }
        for through in ["alias", "here/blobs", "notes/up"] {
            assert!(
                matches!(
                    root.read_dir(Some(Path::new(through)), usize::MAX),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "read_dir('{through}') went through a link"
            );
        }
        assert_eq!(fs::read(dir.join("blobs/evidence"))?, b"kept");
        // The real names still work.
        assert_eq!(
            root.read_dir(Some(Path::new("blobs")), usize::MAX)?.len(),
            1
        );
        root.remove_file("blobs/evidence")?;

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn read_dir_reads_no_more_entries_than_asked() -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("list-limit");
        fs::create_dir_all(&dir)?;
        for i in 0..10 {
            fs::write(dir.join(format!("f{i}.txt")), b"x")?;
        }
        let root = WorkspaceRoot::open(&dir)?;
        assert_eq!(root.read_dir(None, 3)?.len(), 3);
        assert_eq!(root.read_dir(None, usize::MAX)?.len(), 10);
        assert!(root.read_dir(None, 0)?.is_empty());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_escape_and_distinguishes_real_permission_denied()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = unique_tmp("symlink-perm");
        let outside = unique_tmp("outside");
        fs::create_dir_all(&dir)?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("secret.txt"), b"host-secret")?;
        symlink(outside.join("secret.txt"), dir.join("escape.txt"))?;

        let root = WorkspaceRoot::open(&dir)?;
        assert!(matches!(
            root.read_to_string("escape.txt"),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        assert!(matches!(
            root.write_bytes("escape.txt", b"overwrite"),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        assert_eq!(
            fs::read_to_string(outside.join("secret.txt"))?,
            "host-secret"
        );

        // Real OS PermissionDenied (EACCES) inside workspace should surface as Io, not EscapeBlocked
        let locked = dir.join("locked.txt");
        fs::write(&locked, b"private")?;
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
        let res = root.read_to_string("locked.txt");
        // Restore permissions before assertions so cleanup always succeeds
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o600));
        if let Err(err) = res {
            // Note: running as root can still read mode 000 files; only assert when OS denied it.
            assert!(
                matches!(err, FsConfinementError::Io(ref io_err) if io_err.kind() == io::ErrorKind::PermissionDenied),
                "expected Io(PermissionDenied) for chmod 000 file, got {err:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_bytes_returns_binary_and_refuses_hostile_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        let dir = unique_tmp("bytes");
        let outside = unique_tmp("bytes-outside");
        fs::create_dir_all(dir.join("bin"))?;
        fs::create_dir_all(&outside)?;
        let blob = [0x7f_u8, b'E', b'L', b'F', 0x00, 0xff, 0xfe, 0x80];
        fs::write(dir.join("bin/tool"), blob)?;
        fs::write(outside.join("secret.bin"), b"host-secret")?;
        symlink(outside.join("secret.bin"), dir.join("escape.bin"))?;
        symlink("bin/tool", dir.join("alias.bin"))?;
        let root = WorkspaceRoot::open(&dir)?;

        assert_eq!(root.read_bytes("bin/tool", 8)?, blob);
        // Not UTF-8: read_to_string refuses what read_bytes returns.
        assert!(root.read_to_string("bin/tool").is_err());
        assert!(matches!(
            root.read_bytes("bin/tool", 7),
            Err(FsConfinementError::TooLarge { limit: 7, .. })
        ));
        // Both readers share one rule for symlinks: one inside the root is followed, one out of
        // it is refused.
        assert_eq!(root.read_bytes("alias.bin", 8)?, blob);
        assert!(matches!(
            root.read_bytes("escape.bin", 64),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        assert!(matches!(
            root.read_to_string("escape.bin"),
            Err(FsConfinementError::EscapeBlocked { .. })
        ));
        for bad in [
            "",
            ".",
            "/",
            "/etc/passwd",
            "../outside.bin",
            "bin/../../x",
            "./bin/tool",
        ] {
            assert!(
                matches!(
                    root.read_bytes(bad, 64),
                    Err(FsConfinementError::EscapeBlocked { .. })
                ),
                "expected EscapeBlocked for '{bad}'"
            );
        }
        // Control characters are just bytes of a name that does not exist: never a different file.
        for odd in ["bin/tool\n", "bin\u{0}/tool", "bin/\u{1b}[2Jtool"] {
            assert!(root.read_bytes(odd, 64).is_err(), "'{odd:?}' must not read");
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }
    #[test]
    fn a_picked_file_is_read_whole_and_a_relative_path_is_refused()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("picked");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("tool"), b"\x7fELF-ish")?;
        assert_eq!(read_picked_file(&dir.join("tool"), 64)?, b"\x7fELF-ish");
        let mut opened = [0; 4];
        std::io::Read::read_exact(&mut open_picked_file(&dir.join("tool"))?, &mut opened)?;
        assert_eq!(&opened, b"\x7fELF");
        assert!(matches!(
            open_picked_file(&dir),
            Err(PickedFileError::Directory(_))
        ));
        // A link among the folders above the file is fine (`/tmp` is one on macOS).
        let name = dir.file_name().ok_or("temp dir has no name")?;
        assert_eq!(
            read_picked_file(&dir.join("../").join(name).join("tool"), 64)?,
            b"\x7fELF-ish"
        );
        assert!(matches!(
            read_picked_file(Path::new("tool"), 64),
            Err(PickedFileError::NotAbsolute(_))
        ));
        assert!(matches!(
            read_picked_file(&dir.join("missing"), 64),
            Err(PickedFileError::Io { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn a_picked_folder_oversized_file_and_root_are_refused_with_their_own_words()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("picked-refused");
        fs::create_dir_all(dir.join("folder"))?;
        fs::write(dir.join("big"), vec![7u8; 1025])?;
        fs::write(dir.join("exact"), vec![7u8; 1024])?;
        let Err(folder) = read_picked_file(&dir.join("folder"), 1024) else {
            return Err("a folder was read".into());
        };
        assert!(matches!(folder, PickedFileError::Directory(_)));
        assert!(folder.to_string().contains("is a folder"));
        let Err(big) = read_picked_file(&dir.join("big"), 1024) else {
            return Err("an oversized file was read".into());
        };
        assert!(matches!(
            big,
            PickedFileError::TooLarge {
                size: 1025,
                limit: 1024,
                ..
            }
        ));
        assert!(big.to_string().contains("1025 bytes"));
        assert_eq!(read_picked_file(&dir.join("exact"), 1024)?.len(), 1024);
        assert!(matches!(
            read_picked_file(Path::new("/"), 1024),
            Err(PickedFileError::Directory(_))
        ));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_picked_open_itself_refuses_a_link_put_in_place_after_the_check()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("picked-swap");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("real"), b"secret")?;
        // The state after the swap: the name is a link to a regular file. The check before the
        // open is not run; only the open's own no-follow stands in the way.
        // Relative, so that following it stays inside the folder: a cap-std open that followed
        // it would succeed, where an absolute target would be refused as an escape either way.
        std::os::unix::fs::symlink("real", dir.join("swapped"))?;
        let ambient = Dir::open_ambient_dir(&dir, ambient_authority())?;
        assert!(ambient.open_with("swapped", &picked_options()).is_err());
        assert!(ambient.open_with("real", &picked_options()).is_ok());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_picked_symlink_or_pipe_is_refused_without_being_read()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("picked-special");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("real"), b"secret")?;
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link"))?;
        std::os::unix::fs::symlink(&dir, dir.join("dirlink"))?;
        for link in ["link", "dirlink"] {
            let Err(refused) = read_picked_file(&dir.join(link), 64) else {
                return Err(format!("{link} was read").into());
            };
            assert!(matches!(refused, PickedFileError::Symlink(_)), "{link}");
            assert!(refused.to_string().contains("symbolic link"));
        }
        let fifo = dir.join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()?
                .success()
        );
        let Err(refused) = read_picked_file(&fifo, 64) else {
            return Err("a pipe was read".into());
        };
        assert!(matches!(refused, PickedFileError::NotRegular(_)));
        assert!(refused.to_string().contains("not a regular file"));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

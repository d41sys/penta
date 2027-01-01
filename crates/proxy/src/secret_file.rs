//! The secrets a workspace keeps: passwords, client keys and signing keys. They live outside
//! the workspace, in `secrets/<key>/` of Penta's own folder, owner-only, where `<key>` stands for
//! the folder of the database. So whatever may read a workspace (a plugin, an agent, an archive)
//! does not get them, and a workspace moved or copied elsewhere has none.
//!
//! Files an older version left beside the database are moved on first use. This is the one place
//! that resolves where a secret is.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use domain::WorkspaceStore;
use policy::fs_root::create_private_dir;
use policy::{FsConfinementError, WorkspaceLock, WorkspaceRoot, effective_user};
use zeroize::Zeroizing;

/// The login passwords, the proxy passwords, the JWT keys, the headers of remote MCP servers,
/// the alert channels with their addresses and, before each id, a client certificate with its
/// key.
pub(crate) const LOGINS: &str = ".penta-vault-logins.json";
pub(crate) const PROXY_PASSWORDS: &str = ".penta-vault-proxy-auth.json";
pub const JWT_KEYS_FILE: &str = ".penta-vault-jwt-keys.json";
pub(crate) const MCP_HEADERS: &str = ".penta-vault-mcp-headers.json";
pub(crate) const ALERT_CHANNELS: &str = ".penta-vault-alert-channels.json";
pub(crate) const CERT_PREFIX: &str = ".penta-vault-client-cert-";
/// After a certificate's file name: the file naming the destination it was saved for.
pub(crate) const BINDING_SUFFIX: &str = ".for";

/// The lock an older version took beside the database; it holds nothing.
const OLD_LOGIN_LOCK: &str = ".penta-vault-logins.lock";
/// Held while a secret file is written, moved or removed.
const FOLDER_LOCK: &str = ".lock";
const LOCK_WAIT: Duration = Duration::from_secs(5);
pub(crate) const MAX_SECRET_BYTES: u64 = 8 * 1024 * 1024;

/// The key-value entry naming the places secrets were saved for, so that a workspace that was
/// moved can say why it has none.
const PLACES_KEY: &str = "secrets_place";

const NO_HOME: &str = "there is no home folder, so Penta has nowhere to keep this secret; set HOME or \
                       PENTA_HOME";
const RELATIVE_HOME: &str = "Penta's own folder is given as a relative path, which names another \
                             folder wherever Penta runs from, so no secret is kept or read there; \
                             give PENTA_HOME as a full path";
/// What a workspace at a new place says of a secret it does not find.
pub const SAVED_ELSEWHERE: &str = "saved for a workspace at another place: type it again";

fn place_of(dir: &Path) -> String {
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    blake3::hash(dir.as_os_str().as_encoded_bytes())
        .to_hex()
        .to_string()
}

/// `home`, when it names the same folder wherever Penta runs from.
fn usable(home: Option<&Path>) -> Option<&Path> {
    home.filter(|home| home.is_absolute())
}

/// Where the secrets of the workspace in `dir` are kept; `None` without a home folder.
#[must_use]
pub fn secret_folder(dir: &Path) -> Option<PathBuf> {
    let home = os::penta_home();
    Some(usable(home.as_deref())?.join("secrets").join(place_of(dir)))
}

/// Whether this workspace saved secrets, and none of them for the place it is at now.
#[must_use]
pub fn secrets_saved_elsewhere(store: &WorkspaceStore) -> bool {
    let (Some(dir), Ok(Some(places))) = (store.folder(), store.get_kv(PLACES_KEY)) else {
        return false;
    };
    let here = place_of(&dir);
    let mut places = places.split_whitespace().peekable();
    places.peek().is_some() && places.all(|place| place != here)
}

/// The secrets of one workspace.
pub(crate) struct Secrets<'a> {
    /// The workspace folder, where older versions kept them.
    old: WorkspaceRoot,
    /// Where they are kept; `None` without a home folder.
    new: Option<PathBuf>,
    /// There is a home folder, but its path is relative.
    relative: bool,
    /// The user Penta runs as.
    user: Option<u32>,
    place: String,
    store: Option<&'a WorkspaceStore>,
}

/// What became of an old file.
enum Moved {
    /// Nothing is left to do.
    Done,
    /// It stays in the workspace.
    Left(Left),
}

/// Why an old secret file stays in the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// It says something else than what is saved already.
    Differs,
    /// A client certificate that no setting in effect names, so it has no destination: its
    /// settings may still wait to be allowed.
    UnnamedCertificate,
    /// It could not be read as a plain file of the workspace, for this reason.
    Unreadable(String),
    /// Another user owns it: a run as somebody else must not take the only copy.
    OtherOwner,
    /// Another user owns Penta's folder.
    OtherHome,
}

/// An old secret file that stays in the workspace, for a person to look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftBehind {
    pub path: PathBuf,
    pub why: Left,
}

impl std::fmt::Display for LeftBehind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = self.path.display();
        match &self.why {
            Left::Differs => write!(
                f,
                "{path} differs from the saved secrets and was left in the workspace. Check it, \
                 then delete it."
            ),
            Left::UnnamedCertificate => write!(
                f,
                "{path} holds a client certificate that no setting in effect uses, so it stays. \
                 Allow this workspace's proxy settings and open it again; delete it only if no \
                 setting uses it."
            ),
            Left::Unreadable(why) => write!(
                f,
                "{path} was left in the workspace: it cannot be read safely ({why}). Make it a \
                 plain file of the workspace that you can read, and open the workspace again."
            ),
            Left::OtherOwner => write!(
                f,
                "{path} belongs to another user and was not moved or read. Run Penta as that \
                 user, or type the secret again."
            ),
            Left::OtherHome => write!(
                f,
                "{path} was not moved: Penta's folder belongs to another user. Run Penta as \
                 that user, or give PENTA_HOME a folder of your own."
            ),
        }
    }
}

/// An old file's content, and whether the user Penta runs as owns it.
type Old = (Zeroizing<Vec<u8>>, bool);

/// An old file, read whole.
fn read_old(
    root: &WorkspaceRoot,
    name: &str,
    user: Option<u32>,
) -> Result<Option<Old>, FsConfinementError> {
    match root.read_no_links_with_owner(name, MAX_SECRET_BYTES) {
        Ok((bytes, owner)) => Ok(Some((Zeroizing::new(bytes), owner == user))),
        Err(FsConfinementError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl<'a> Secrets<'a> {
    /// The secrets of `store`; `None` for a workspace held in memory.
    pub(crate) fn of(store: &'a WorkspaceStore) -> Result<Option<Self>, String> {
        let Some(dir) = store.folder() else {
            return Ok(None);
        };
        let mut secrets = Self::at(os::penta_home().as_deref(), &dir)?;
        secrets.store = Some(store);
        Ok(Some(secrets))
    }

    /// The secrets of the workspace in `dir`, with Penta's own folder `home`.
    pub(crate) fn at(home: Option<&Path>, dir: &Path) -> Result<Self, String> {
        let place = place_of(dir);
        Ok(Self {
            old: WorkspaceRoot::open(dir)
                .map_err(|e| format!("cannot open the workspace folder: {e}"))?,
            new: usable(home).map(|home| home.join("secrets").join(&place)),
            relative: home.is_some() && usable(home).is_none(),
            user: effective_user(),
            place,
            store: None,
        })
    }

    /// The new folder, made owner-only, or `None` without a home folder.
    fn folder(&self) -> Result<Option<WorkspaceRoot>, String> {
        if self.relative {
            return Err(RELATIVE_HOME.to_string());
        }
        let Some(path) = &self.new else {
            return Ok(None);
        };
        let failed = |e: &dyn std::fmt::Display| {
            format!("cannot use the secrets folder {}: {e}", path.display())
        };
        let missing = path.ancestors().take_while(|dir| !dir.exists()).count();
        if let Some(parent) = path.parent() {
            create_private_dir(parent).map_err(|e| failed(&e))?;
        }
        create_private_dir(path).map_err(|e| failed(&e))?;
        // Each folder just made is an entry of the one above it, which a crash must not lose.
        for above in path.ancestors().skip(1).take(missing) {
            sync_dir(above).map_err(|e| failed(&e))?;
        }
        WorkspaceRoot::open(path).map(Some).map_err(|e| failed(&e))
    }

    fn locked(folder: &WorkspaceRoot) -> Result<WorkspaceLock, String> {
        folder
            .lock_exclusive(FOLDER_LOCK, LOCK_WAIT)
            .map_err(|e| format!("cannot lock the secrets folder: {e}"))
    }

    /// Lock the secrets for a change that reads before it writes.
    pub(crate) fn lock(&self, name: &str) -> Result<Option<WorkspaceLock>, String> {
        let Some(folder) = self.folder()? else {
            return Ok(None);
        };
        folder
            .lock_exclusive(format!("{name}.lock"), LOCK_WAIT)
            .map(Some)
            .map_err(|e| format!("cannot lock {name}: {e}"))
    }

    /// The content of `name`, or `None` when none is saved.
    ///
    /// # Errors
    /// An old file cannot be moved, or the saved one cannot be read.
    pub(crate) fn read(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        self.move_in(name)?;
        if self.relative {
            return Err(RELATIVE_HOME.to_string());
        }
        let Some(path) = self.new.as_ref().filter(|path| path.is_dir()) else {
            return Ok(None);
        };
        let folder = WorkspaceRoot::open(path).map_err(|e| format!("cannot read {name}: {e}"))?;
        read_optional(&folder, name).map_err(|e| format!("cannot read {name}: {e}"))
    }

    /// Whether `name` is saved, in either place, without moving anything.
    pub(crate) fn exists(&self, name: &str) -> bool {
        if self.relative {
            return false;
        }
        let new = self.new.as_ref().map(|path| path.join(name));
        new.is_some_and(|path| path.is_file())
            || matches!(read_old(&self.old, name, self.user), Ok(Some((_, true))))
    }

    /// Save `data` as `name`.
    ///
    /// # Errors
    /// There is no home folder, or it cannot be written.
    pub(crate) fn write(&self, name: &str, data: &[u8]) -> Result<(), String> {
        self.move_in(name)?;
        let folder = self.folder()?.ok_or(NO_HOME)?;
        let _lock = Self::locked(&folder)?;
        folder
            .write_private_atomic(name, data)
            .map_err(|e| format!("cannot write {name}: {e}"))?;
        self.sync()
            .map_err(|e| format!("cannot write {name}: {e}"))?;
        self.note_place();
        Ok(())
    }

    /// Remove `name` from both places, so that an old copy does not come back.
    ///
    /// # Errors
    /// The saved file cannot be removed.
    pub(crate) fn remove(&self, name: &str) -> Result<(), String> {
        // Without a home folder nothing is read, so nothing is taken away either.
        let Some(folder) = self.folder()? else {
            return Ok(());
        };
        let _lock = Self::locked(&folder)?;
        remove_optional(&folder, name).map_err(|e| format!("cannot remove {name}: {e}"))?;
        // An old copy that cannot be removed, in a workspace that cannot be written, stays.
        let _ = remove_optional(&self.old, name);
        Ok(())
    }

    /// Keep `name` under another name beside it, as if none were saved. Returns where.
    ///
    /// # Errors
    /// It cannot be read, written or removed.
    pub(crate) fn set_aside(&self, name: &str) -> Result<PathBuf, String> {
        let (Some(folder), Some(path)) = (self.folder()?, &self.new) else {
            return Err(NO_HOME.to_string());
        };
        let _lock = Self::locked(&folder)?;
        let failed = |e: &dyn std::fmt::Display| format!("cannot set {name} aside: {e}");
        let held = read_optional(&folder, name)
            .map_err(|e| failed(&e))?
            .ok_or_else(|| failed(&"it is gone"))?;
        let aside = format!("{name}.damaged-{}", crate::now_ms());
        folder
            .write_private_atomic(&aside, &held)
            .map_err(|e| failed(&e))?;
        self.sync().map_err(|e| failed(&e))?;
        remove_optional(&folder, name).map_err(|e| failed(&e))?;
        Ok(path.join(aside))
    }

    /// Whether there is a home folder to save in.
    pub(crate) fn can_save(&self) -> Result<(), String> {
        let why = if self.relative {
            RELATIVE_HOME
        } else {
            NO_HOME
        };
        self.new.as_ref().map(|_| ()).ok_or_else(|| why.to_string())
    }

    /// The names of the files in either place, unfinished ones too.
    pub(crate) fn names(&self) -> Vec<String> {
        let new = self
            .new
            .as_ref()
            .and_then(|path| WorkspaceRoot::open(path).ok());
        let mut names: Vec<String> = [Some(&self.old), new.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|root| root.read_dir(None, usize::MAX).ok())
            .flatten()
            .map(|entry| entry.name)
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// Flush the new folder's entries, and its own in `secrets/`, so that a file renamed into
    /// it outlasts a crash.
    fn sync(&self) -> io::Result<()> {
        let Some(path) = &self.new else {
            return Ok(());
        };
        sync_dir(path)?;
        path.parent().map_or(Ok(()), sync_dir)
    }

    fn note_place(&self) {
        let Some(store) = self.store else {
            return;
        };
        let held = store.get_kv(PLACES_KEY).ok().flatten().unwrap_or_default();
        if held.split_whitespace().any(|place| place == self.place) {
            return;
        }
        let places = format!("{held} {}", self.place);
        // A database that cannot be written keeps working, and only says less after a move.
        let _ = store.set_kv(PLACES_KEY, places.trim(), crate::now_ms());
    }

    /// Move an old `name` out of the workspace. Each step leaves a state this finishes from: the
    /// new file is written whole and read back before the old one goes. A client certificate
    /// is written after the destination its settings name for it, and not without one.
    ///
    /// # Errors
    /// The new file cannot be written. The old one stays.
    fn move_in(&self, name: &str) -> Result<Moved, String> {
        // Older versions recorded no destination and had no file of MCP headers or alert
        // channels: one found in a workspace is not adopted.
        if [MCP_HEADERS, ALERT_CHANNELS].contains(&name)
            || name.starts_with(CERT_PREFIX) && name.ends_with(BINDING_SUFFIX)
        {
            return Ok(Moved::Done);
        }
        // Whatever cannot be read as a plain file of this folder is left, and said. A link is
        // not followed: what it names is not ours to read or remove.
        match read_old(&self.old, name, self.user) {
            Ok(None) => return Ok(Moved::Done),
            Ok(Some((_, true))) => {}
            Ok(Some((_, false))) => return Ok(Moved::Left(Left::OtherOwner)),
            Err(e) => return Ok(Moved::Left(Left::Unreadable(e.to_string()))),
        }
        if self.foreign_home() {
            return Ok(Moved::Left(Left::OtherHome));
        }
        let Some(folder) = self.folder()? else {
            return Ok(Moved::Done);
        };
        let _lock = Self::locked(&folder)?;
        let failed =
            |e: &dyn std::fmt::Display| format!("cannot move {name} out of the workspace: {e}");
        // Another process may have finished meanwhile.
        let old = match read_old(&self.old, name, self.user).map_err(|e| failed(&e))? {
            Some((old, true)) => old,
            Some((_, false)) => return Ok(Moved::Left(Left::OtherOwner)),
            None => return Ok(Moved::Done),
        };
        match read_optional(&folder, name).map_err(|e| failed(&e))? {
            Some(held) if held == old => {}
            Some(_) => return Ok(Moved::Left(Left::Differs)),
            None => {
                if let Some(id) = name
                    .strip_prefix(CERT_PREFIX)
                    .and_then(|rest| rest.strip_suffix(".pem"))
                {
                    let destination = self
                        .store
                        .and_then(|store| crate::upstream::certificate_destination(store, id));
                    let Some(destination) = destination else {
                        return Ok(Moved::Left(Left::UnnamedCertificate));
                    };
                    folder
                        .write_private_atomic(
                            format!("{name}{BINDING_SUFFIX}"),
                            destination.as_bytes(),
                        )
                        .map_err(|e| failed(&e))?;
                }
                folder
                    .write_private_atomic(name, &old)
                    .map_err(|e| failed(&e))?;
                let back = read_optional(&folder, name).map_err(|e| failed(&e))?;
                if back.is_none_or(|back| back != old) {
                    return Err(failed(&"the copy does not read back"));
                }
            }
        }
        self.sync().map_err(|e| failed(&e))?;
        self.note_place();
        // Only the content that was copied is removed; a read-only workspace keeps it.
        let again = read_optional(&self.old, name);
        if again.is_ok_and(|again| again == Some(old)) && self.old.remove_file(name).is_ok() {
            self.remove_leftovers(name);
        }
        Ok(Moved::Done)
    }

    /// What an older version left beside a file that now is elsewhere: unfinished writes of it,
    /// which hold secrets too, and the login lock.
    fn remove_leftovers(&self, name: &str) {
        let unfinished = format!("{name}.tmp-");
        let Ok(entries) = self.old.read_dir(None, usize::MAX) else {
            return;
        };
        for entry in entries {
            let lock = name == LOGINS && entry.name == OLD_LOGIN_LOCK;
            if lock || entry.name.starts_with(&unfinished) {
                let _ = self.old.remove_file(&entry.name);
            }
        }
    }

    /// Whether Penta's folder is there and belongs to another user: nothing is moved into it.
    fn foreign_home(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let home = self.new.as_ref().and_then(|path| path.parent()?.parent());
            home.and_then(|home| std::fs::metadata(home).ok())
                .is_some_and(|home| Some(home.uid()) != self.user)
        }
        #[cfg(not(unix))]
        false
    }

    /// Whether the user Penta runs as owns both the workspace and Penta's folder: a run as
    /// somebody else must not take the only copy of a secret.
    pub(crate) fn are_ours(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let dir = self.store.and_then(WorkspaceStore::folder);
            !self.foreign_home()
                && dir
                    .and_then(|dir| std::fs::metadata(dir).ok())
                    .is_some_and(|dir| Some(dir.uid()) == self.user)
        }
        #[cfg(not(unix))]
        true
    }

    /// Whether a secret of this workspace is saved in the new place.
    fn holds_any(&self) -> bool {
        let folder = self
            .new
            .as_ref()
            .and_then(|path| WorkspaceRoot::open(path).ok());
        let entries = folder.and_then(|folder| folder.read_dir(None, usize::MAX).ok());
        entries.into_iter().flatten().any(|entry| {
            [
                LOGINS,
                PROXY_PASSWORDS,
                JWT_KEYS_FILE,
                MCP_HEADERS,
                ALERT_CHANNELS,
            ]
            .contains(&entry.name.as_str())
                || entry.name.starts_with(CERT_PREFIX) && entry.name.ends_with(".pem")
        })
    }

    /// Move every old file out, and name those left in the workspace.
    fn move_all(&self) -> Result<Vec<(String, Left)>, String> {
        // Asked for by name as well as listed: a listing leaves links out, which are to be told
        // of too.
        let mut names = self.names();
        names.retain(|name| name.starts_with(CERT_PREFIX) && name.ends_with(".pem"));
        names.extend([LOGINS, PROXY_PASSWORDS, JWT_KEYS_FILE].map(str::to_string));
        if let Some(store) = self.store {
            names.extend(crate::upstream::certificate_files(store));
        }
        names.sort_unstable();
        names.dedup();
        let mut left = Vec::new();
        for name in names {
            if let Moved::Left(why) = self.move_in(&name)? {
                left.push((name, why));
            }
        }
        Ok(left)
    }

    /// `true` the first time it is asked about `name`.
    fn tell_once(&self, name: &str) -> bool {
        // Nothing is made in another user's folder, so it is said each time.
        if self.foreign_home() {
            return true;
        }
        let Ok(Some(folder)) = self.folder() else {
            return false;
        };
        let marker = format!("{name}.told");
        matches!(read_optional(&folder, &marker), Ok(None))
            && folder.write_private_atomic(&marker, b"").is_ok()
    }
}

fn read_optional(
    root: &WorkspaceRoot,
    name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, FsConfinementError> {
    match root.read_bytes_no_links(name, MAX_SECRET_BYTES) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(FsConfinementError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn remove_optional(root: &WorkspaceRoot, name: &str) -> Result<(), FsConfinementError> {
    match root.remove_file(name) {
        Err(FsConfinementError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Flush the entries of the folder `dir`.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Move the secret files an older version kept in the workspace to Penta's folder. Returns the
/// old files that stay, each once.
///
/// # Errors
/// A file cannot be written in the new place; the old one stays.
pub fn migrate_secrets(store: &WorkspaceStore) -> Result<Vec<LeftBehind>, String> {
    let (Some(secrets), Some(dir)) = (Secrets::of(store)?, store.folder()) else {
        return Ok(Vec::new());
    };
    let left = secrets.move_all()?;
    // A command that only read may have moved them, and could not say where to.
    if secrets.holds_any() {
        secrets.note_place();
    }
    Ok(left
        .into_iter()
        .filter(|(name, why)| *why == Left::OtherOwner || secrets.tell_once(name))
        .map(|(name, why)| LeftBehind {
            path: dir.join(name),
            why,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn without_a_home_folder_nothing_is_saved_and_nothing_is_read() -> TestResult {
        let workspace = tempfile::tempdir()?;
        std::fs::write(workspace.path().join(LOGINS), "old")?;
        let secrets = Secrets::at(None, workspace.path())?;

        let Err(refused) = secrets.write(LOGINS, b"new") else {
            return Err("saved".into());
        };
        assert!(refused.contains("no home folder"), "{refused}");
        assert_eq!(secrets.read(LOGINS)?, None);
        assert_eq!(std::fs::read(workspace.path().join(LOGINS))?, b"old");
        Ok(())
    }

    /// Every state a crash can leave between the steps of a move.
    #[test]
    fn a_move_cut_short_at_any_step_is_finished_by_the_next_read() -> TestResult {
        let home = tempfile::tempdir()?;
        let cases: [(&str, Option<&str>, Option<&str>); 4] = [
            // Nothing copied yet.
            ("before the copy", Some("kept"), None),
            // An unfinished copy beside none.
            ("during the copy", Some("kept"), None),
            // Copied, the old one not removed.
            ("before the removal", Some("kept"), Some("kept")),
            ("after the removal", None, Some("kept")),
        ];
        for (at, old, new) in cases {
            let workspace = tempfile::tempdir()?;
            let secrets = Secrets::at(Some(home.path()), workspace.path())?;
            let folder = secrets.folder()?.ok_or("no folder")?;
            if let Some(old) = old {
                std::fs::write(workspace.path().join(LOGINS), old)?;
            }
            if let Some(new) = new {
                folder.write_private_atomic(LOGINS, new.as_bytes())?;
            }
            if at == "during the copy" {
                folder.write_private_atomic(format!("{LOGINS}.tmp-1-1"), b"ke")?;
            }

            let read = secrets.read(LOGINS)?.ok_or(at)?;

            assert_eq!(*read, b"kept", "{at}");
            assert!(!workspace.path().join(LOGINS).exists(), "{at}");
        }
        Ok(())
    }

    #[test]
    fn a_new_file_wins_and_an_old_one_that_differs_is_told_of_once() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
        let secrets = Secrets::of(&store)?.ok_or("no folder")?;
        secrets.write(LOGINS, b"new")?;
        let old = dir.path().join(LOGINS);
        std::fs::write(&old, "other")?;

        let left = LeftBehind {
            path: dir.path().canonicalize()?.join(LOGINS),
            why: Left::Differs,
        };
        assert_eq!(migrate_secrets(&store)?, [left]);
        assert_eq!(migrate_secrets(&store)?, []);
        assert_eq!(*secrets.read(LOGINS)?.ok_or("gone")?, b"new");
        assert_eq!(std::fs::read(&old)?, b"other");

        // The same content is no longer needed beside the database.
        std::fs::write(&old, "new")?;
        migrate_secrets(&store)?;
        assert!(!old.exists());

        // An old copy goes with the saved one, so that it does not come back.
        std::fs::write(&old, "other")?;
        secrets.remove(LOGINS)?;
        assert_eq!(secrets.read(LOGINS)?, None);
        Ok(())
    }

    #[test]
    fn several_at_once_move_a_file_without_losing_it() -> TestResult {
        let home = tempfile::tempdir()?;
        for _ in 0..20 {
            let workspace = tempfile::tempdir()?;
            std::fs::write(workspace.path().join(LOGINS), "kept")?;
            let reads = std::thread::scope(|scope| {
                let readers: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            Secrets::at(Some(home.path()), workspace.path())?.read(LOGINS)
                        })
                    })
                    .collect();
                readers.into_iter().map(|r| r.join()).collect::<Vec<_>>()
            });
            for read in reads {
                let read = read.map_err(|_| "panicked")??.ok_or("lost")?;
                assert_eq!(*read, b"kept");
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_workspace_that_cannot_be_written_keeps_its_old_file_and_works() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;
        let home = tempfile::tempdir()?;
        let workspace = tempfile::tempdir()?;
        std::fs::write(workspace.path().join(LOGINS), "kept")?;
        let mode = |mode| {
            std::fs::set_permissions(workspace.path(), std::fs::Permissions::from_mode(mode))
        };
        mode(0o500)?;
        let secrets = Secrets::at(Some(home.path()), workspace.path())?;
        let first = secrets.read(LOGINS);
        let again = secrets.read(LOGINS);
        mode(0o700)?;

        assert_eq!(*first?.ok_or("lost")?, b"kept");
        assert_eq!(*again?.ok_or("lost")?, b"kept");
        assert!(workspace.path().join(LOGINS).exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_old_file_that_is_a_link_is_left_and_named_with_the_reason() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
        std::fs::write(dir.path().join("notes"), "not ours")?;
        std::os::unix::fs::symlink("notes", dir.path().join(LOGINS))?;
        std::fs::hard_link(dir.path().join("notes"), dir.path().join(PROXY_PASSWORDS))?;

        let left = migrate_secrets(&store)?;

        let names: Vec<_> = left.iter().filter_map(|l| l.path.file_name()).collect();
        assert_eq!(names, [LOGINS, PROXY_PASSWORDS]);
        for one in &left {
            assert!(matches!(one.why, Left::Unreadable(_)), "{one}");
        }
        let secrets = Secrets::of(&store)?.ok_or("no folder")?;
        assert_eq!(secrets.read(LOGINS)?, None);
        assert_eq!(std::fs::read(dir.path().join("notes"))?, b"not ours");
        assert!(dir.path().join(LOGINS).is_symlink());
        Ok(())
    }

    #[test]
    fn a_relative_home_folder_keeps_and_gives_nothing() -> TestResult {
        let workspace = tempfile::tempdir()?;
        std::fs::write(workspace.path().join(LOGINS), "old")?;
        let secrets = Secrets::at(Some(Path::new("relative-home")), workspace.path())?;

        let written = secrets.write(LOGINS, b"new").err().ok_or("saved")?;
        let read = secrets.read(LOGINS).err().ok_or("read")?;

        for said in [written, read] {
            assert!(said.contains("full path"), "{said}");
        }
        assert!(!secrets.exists(LOGINS));
        assert_eq!(std::fs::read(workspace.path().join(LOGINS))?, b"old");
        assert!(!Path::new("relative-home").exists());
        Ok(())
    }

    #[test]
    fn a_workspace_at_another_place_has_none_and_knows_why() -> TestResult {
        let parent = tempfile::tempdir()?;
        let first = parent.path().join("first");
        std::fs::create_dir(&first)?;
        let store = WorkspaceStore::open(first.join("workspace.db"))?;
        Secrets::of(&store)?
            .ok_or("no folder")?
            .write(LOGINS, b"kept")?;
        assert!(!secrets_saved_elsewhere(&store));
        drop(store);

        let moved = parent.path().join("moved");
        std::fs::rename(&first, &moved)?;
        let store = WorkspaceStore::open(moved.join("workspace.db"))?;

        let secrets = Secrets::of(&store)?.ok_or("no folder")?;
        assert_eq!(secrets.read(LOGINS)?, None);
        assert!(secrets_saved_elsewhere(&store));
        // Once something is saved for this place, what is missing was never saved.
        secrets.write(PROXY_PASSWORDS, b"typed again")?;
        assert!(!secrets_saved_elsewhere(&store));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_run_as_another_user_does_not_take_the_only_copy() -> TestResult {
        let home = tempfile::tempdir()?;
        let workspace = tempfile::tempdir()?;
        let old = workspace.path().join(LOGINS);
        std::fs::write(&old, "kept")?;
        let mut other = Secrets::at(Some(home.path()), workspace.path())?;
        other.user = effective_user().map(|user| user + 1);

        assert_eq!(other.move_all()?, [(LOGINS.to_string(), Left::OtherOwner)]);
        assert_eq!(other.read(LOGINS)?, None);
        assert!(!other.exists(LOGINS));
        assert!(old.exists());
        // Nothing was made in Penta's folder for it.
        assert!(!home.path().join("secrets").exists());

        // The user's own file and somebody else's folder, as `/usr` is to all but root.
        if effective_user() != Some(0) {
            let foreign = Secrets::at(Some(Path::new("/usr")), workspace.path())?;
            assert_eq!(foreign.move_all()?, [(LOGINS.to_string(), Left::OtherHome)]);
            assert!(old.exists());
        }
        Ok(())
    }

    #[test]
    fn a_writing_open_records_where_secrets_already_saved_are_for() -> TestResult {
        let parent = tempfile::tempdir()?;
        let first = parent.path().join("first");
        std::fs::create_dir(&first)?;
        let database = first.join("workspace.db");
        let store = WorkspaceStore::open(&database)?;
        // Moved there by a command that could not write the database.
        Secrets::at(os::penta_home().as_deref(), &first)?.write(LOGINS, b"kept")?;

        migrate_secrets(&store)?;
        drop(store);
        let moved = parent.path().join("moved");
        std::fs::rename(&first, &moved)?;

        let store = WorkspaceStore::open(moved.join("workspace.db"))?;
        assert!(secrets_saved_elsewhere(&store));
        Ok(())
    }
}

//! Copies of the workspace database, in `backups/` beside it: taken before a schema upgrade and
//! while a workspace is open, restored by hand, and a salvage of a damaged one.
//!
//! A backup holds the database only. Bodies are content-addressed files that never change, so
//! they are not copied again and again: a restore finds every body still under `blobs/`, and
//! one that a purge has deleted since the backup stays deleted.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, ErrorCode, OpenFlags, params_from_iter};
use serde::{Deserialize, Serialize};

use super::{StoreError, WorkspaceStore, check_integrity, refuse_newer_schema};
use crate::disk;

/// The folder of the backups, beside the database.
pub const BACKUPS_DIR: &str = "backups";
/// The names the database of a workspace may have, the one older workspaces have first. A
/// folder can hold both: then the first is the workspace's.
pub const DATABASE_NAMES: [&str; 2] = ["workspace.db", "workspace.sqlite"];
/// Added to a database's name for the copy a restore is about to put in its place.
const RESTORING: &str = ".restoring";
/// The workspace key the periodic backup's settings are saved under.
pub const BACKUP_SETTINGS_KEY: &str = "backup_settings";
/// Backups taken before an upgrade that are kept.
const UPGRADES_KEPT: usize = 3;
/// What an upgrade backup leaves free for the upgrade itself.
const UPGRADE_RESERVE_BYTES: u64 = 64 << 20;

/// What a purge did to the backups, which held what it deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgedBackups {
    /// Older backups removed, a fresh one having been taken and checked first.
    pub removed: usize,
    /// Backups that still hold what was deleted.
    pub kept: usize,
    /// Why they were kept, and where they are.
    pub trouble: Option<String>,
}

impl std::fmt::Display for PurgedBackups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.removed > 0 || self.kept == 0 {
            write!(
                f,
                "Removed {} older backup(s), which still held what was deleted, and took a \
                 fresh one.",
                self.removed
            )?;
        }
        if self.kept > 0 {
            if self.removed > 0 {
                f.write_str(" ")?;
            }
            write!(
                f,
                "The deleted data is still in {} backup(s): {}",
                self.kept,
                self.trouble
                    .as_deref()
                    .unwrap_or("they could not be replaced")
            )?;
        }
        Ok(())
    }
}

/// Whether and how often an open workspace is backed up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupSettings {
    pub enabled: bool,
    pub interval_minutes: u32,
    pub keep: u32,
}

impl Default for BackupSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_minutes: 60,
            keep: 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupKind {
    /// Taken while the workspace was open, or asked for.
    Auto,
    /// Taken before the schema was upgraded.
    Upgrade,
    /// The database a restore took the place of.
    Replaced,
}

/// The name of a copy of an upgrade that has not finished; renamed to `upgrade-` once it has.
const UPGRADING: &str = "upgrading";

/// Between what a backup's name says about itself and the database it is of.
const OF: &str = "-of-";

impl BackupKind {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Upgrade => "upgrade",
            Self::Replaced => "replaced",
        }
    }
}

/// The file name of the database `db`.
fn database_name(db: &Path) -> String {
    db.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The database a backup of the name `name` was taken of.
fn database_of(name: &str) -> Option<&str> {
    name.split_once(OF).map(|(_, db)| db)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub path: PathBuf,
    pub kind: BackupKind,
    /// When it was taken, in milliseconds since the epoch.
    pub taken_ms: i64,
    pub bytes: u64,
}

impl Backup {
    /// The file's name, which `restore` takes.
    #[must_use]
    pub fn name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// What [`back_up_if_due`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupOutcome {
    Written(Backup),
    Disabled,
    NotDue,
    /// Nothing was written since the newest backup.
    Unchanged,
    /// The disk has too little room; `need` is what a backup would have taken.
    NoSpace {
        free: u64,
        need: u64,
    },
}

/// What a salvage copied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SalvageReport {
    pub rows: u64,
    /// Tables of which some rows could not be read or written.
    pub damaged: Vec<String>,
}

impl WorkspaceStore {
    pub fn backup_settings(&self) -> Result<BackupSettings, StoreError> {
        Ok(match self.get_kv(BACKUP_SETTINGS_KEY)? {
            Some(json) => serde_json::from_str(&json)?,
            None => BackupSettings::default(),
        })
    }

    pub fn set_backup_settings(&self, settings: BackupSettings) -> Result<(), StoreError> {
        let json = serde_json::to_string(&settings)?;
        self.set_kv(BACKUP_SETTINGS_KEY, &json, now_ms())
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn backups_dir(db: &Path) -> PathBuf {
    db.parent().unwrap_or(Path::new(".")).join(BACKUPS_DIR)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// The database of the workspace in `root`: `workspace.sqlite`, or the `workspace.db` an
/// older one has. Everything that opens a workspace asks here.
#[must_use]
pub fn workspace_database(root: &Path) -> PathBuf {
    let [legacy, current] = DATABASE_NAMES.map(|name| root.join(name));
    // A restore that stopped half way may have moved the older one aside: it is still the one.
    if legacy.is_file() || with_suffix(&legacy, RESTORING).is_file() {
        legacy
    } else {
        current
    }
}

/// The other database in the folder of `db`, when it holds both (see [`DATABASE_NAMES`]).
#[must_use]
pub fn other_database(db: &Path) -> Option<PathBuf> {
    Some(other_name(db)?).filter(|other| other.is_file())
}

fn other_name(db: &Path) -> Option<PathBuf> {
    let name = db.file_name()?.to_str()?;
    let [legacy, current] = DATABASE_NAMES;
    let other = if name == current {
        legacy
    } else if name == legacy {
        current
    } else {
        return None;
    };
    Some(db.with_file_name(other))
}

/// Where the database `db` is kept once another takes its place.
fn replaced_path(db: &Path) -> PathBuf {
    backups_dir(db).join(format!(
        "{}-{}{OF}{}",
        BackupKind::Replaced.prefix(),
        now_ms(),
        database_name(db)
    ))
}

/// Move the database at `from`, which was in the place of `db` until a restore, to the backups
/// of `db`, with its log. Its new path is returned.
pub(crate) fn keep_replaced(from: &Path, db: &Path) -> Result<PathBuf, StoreError> {
    private_dir(&backups_dir(db))?;
    let aside = replaced_path(db);
    rename_all(&database_files(from, &aside))?;
    Ok(aside)
}

/// The files of the database `from` that exist, the database itself first, each with its name
/// beside `to`.
fn database_files(from: &Path, to: &Path) -> Vec<(PathBuf, PathBuf)> {
    ["", "-wal", "-shm"]
        .iter()
        .map(|suffix| (with_suffix(from, suffix), with_suffix(to, suffix)))
        .filter(|(from, _)| from.exists())
        .collect()
}

/// Give each file its second name; when one cannot have it, the ones before get theirs back.
fn rename_all(files: &[(PathBuf, PathBuf)]) -> std::io::Result<()> {
    for (at, (from, to)) in files.iter().enumerate() {
        let Err(failed) = fs::rename(from, to) else {
            continue;
        };
        for (from, to) in files[..at].iter().rev() {
            fs::rename(to, from).map_err(|e| {
                std::io::Error::other(format!(
                    "{failed}; then {} could not be moved back to {}: {e}",
                    to.display(),
                    from.display()
                ))
            })?;
        }
        return Err(failed);
    }
    Ok(())
}

/// Refuse to open `db` while it is missing and a restore that stopped half way still holds
/// what it meant to put there: an open would make an empty one.
pub(crate) fn refuse_unfinished_restore(db: &Path) -> Result<(), StoreError> {
    let incoming = with_suffix(db, RESTORING);
    if db.exists() || !incoming.is_file() {
        return Ok(());
    }
    Err(StoreError::Backup(format!(
        "restoring {} stopped half way. To finish it, run the same `penta-cli storage restore` \
         again. The database it was replacing is in {}, in the newest file whose name starts \
         with `replaced-`",
        db.display(),
        backups_dir(db).display()
    )))
}

/// The backups of the database `db`, newest first.
#[must_use]
pub fn list_backups(db: &Path) -> Vec<Backup> {
    let Ok(entries) = fs::read_dir(backups_dir(db)) else {
        return Vec::new();
    };
    let of = database_name(db);
    let mut found: Vec<Backup> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let meta = entry.metadata().ok().filter(fs::Metadata::is_file)?;
            let name = entry.file_name().into_string().ok()?;
            let (head, database) = name.split_once(OF)?;
            if database != of {
                return None;
            }
            // `<kind>-<taken>`, and `-s<schema>` for the copy before an upgrade.
            let mut parts = head.split('-');
            let kind = match parts.next()? {
                "auto" => BackupKind::Auto,
                "upgrade" | UPGRADING => BackupKind::Upgrade,
                "replaced" => BackupKind::Replaced,
                _ => return None,
            };
            Some(Backup {
                taken_ms: parts.next()?.parse().ok()?,
                path: entry.path(),
                kind,
                bytes: meta.len(),
            })
        })
        .collect();
    found.sort_by_key(|b| std::cmp::Reverse(b.taken_ms));
    found
}

fn size_of(db: &Path) -> u64 {
    [db.to_path_buf(), with_suffix(db, "-wal")]
        .iter()
        .filter_map(|p| fs::metadata(p).ok())
        .map(|m| m.len())
        .sum()
}

fn private_dir(dir: &Path) -> Result<(), StoreError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    if fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(StoreError::Backup(format!(
            "{} is a symlink",
            dir.display()
        )));
    }
    Ok(())
}

fn private_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Hold the lock on the backups of `db`, which every process that writes or removes them
/// takes: a copy begun before a purge cannot appear after the old ones are gone.
fn lock_backups(db: &Path) -> Result<fs::File, StoreError> {
    let dir = backups_dir(db);
    private_dir(&dir)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(dir.join(".lock"))?;
    lock.lock()?;
    Ok(lock)
}

/// Take a fresh backup of `db` and, only once it has passed its check, remove the older
/// hourly and upgrade backups: a purge must not leave what it deleted to be restored, nor
/// leave no copy at all. A database a restore replaced may be the only copy of work that was
/// never purged, so it is named, never removed.
fn renew_after_purge(db: &Path) -> PurgedBackups {
    let mut done = PurgedBackups::default();
    let dir = backups_dir(db);
    let moved_aside = db
        .parent()
        .map(crate::archive::set_aside_folders)
        .unwrap_or_default();
    if !dir.is_dir() && moved_aside.is_empty() {
        return done;
    }
    let held = lock_backups(db);
    let (mut replaced, older): (Vec<Backup>, Vec<Backup>) = list_backups(db)
        .into_iter()
        .partition(|b| b.kind == BackupKind::Replaced);
    // An archive may have put this database in the place of one of the other name.
    replaced.extend(
        other_name(db)
            .iter()
            .flat_map(|other| list_backups(other))
            .filter(|b| b.kind == BackupKind::Replaced),
    );
    let names = |backups: &[Backup]| {
        backups
            .iter()
            .map(Backup::name)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut why = Vec::new();
    if !older.is_empty() {
        let fresh = held.as_ref().map_err(ToString::to_string).and_then(|_| {
            read_only(db)
                .and_then(|conn| write_copy_held(&conn, db, BackupKind::Auto.prefix(), None, None))
                .map_err(|e| e.to_string())
        });
        match fresh {
            Ok(fresh) => remove_older(db, &older, &fresh.path, &mut done, &mut why),
            Err(e) => {
                done.kept = older.len();
                why.push(format!(
                    "no fresh copy could be made ({e}), so none was removed: {} (in {})",
                    names(&older),
                    dir.display()
                ));
            }
        }
    }
    if !replaced.is_empty() {
        done.kept += replaced.len();
        why.push(format!(
            "databases a restore replaced are never removed for you: {} (in {})",
            names(&replaced),
            dir.display()
        ));
    }
    if !moved_aside.is_empty() {
        done.kept += moved_aside.len();
        let folders: Vec<String> = moved_aside
            .iter()
            .map(|old| old.display().to_string())
            .collect();
        why.push(format!(
            "what an interrupted restore moved aside is never removed for you: {}",
            folders.join(", ")
        ));
    }
    if !why.is_empty() {
        done.trouble = Some(format!(
            "{}. Delete them by hand to erase what was deleted",
            why.join("; ")
        ));
    }
    done
}

/// Remove the backups `older`, and partial copies, which hold rows too.
fn remove_older(
    db: &Path,
    older: &[Backup],
    fresh: &Path,
    done: &mut PurgedBackups,
    why: &mut Vec<String>,
) {
    let partial = format!("{OF}{}.partial", database_name(db));
    let partials = fs::read_dir(backups_dir(db))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(&partial))
        .map(|e| (e.path(), false));
    let listed = older.iter().map(|b| (b.path.clone(), true));
    for (path, is_backup) in listed.chain(partials) {
        if path == fresh {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => done.removed += usize::from(is_backup),
            Err(e) => {
                done.kept += 1;
                why.push(format!("{} could not be removed: {e}", path.display()));
            }
        }
    }
}

impl WorkspaceStore {
    /// To be called once a purge of traffic has committed, with the store's lock released.
    pub(super) fn purged(&self) {
        let db = self
            .conn
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .path()
            .filter(|p| !p.is_empty())
            .map(PathBuf::from);
        let Some(db) = db else { return };
        let done = renew_after_purge(&db);
        if done.removed == 0 && done.kept == 0 {
            return;
        }
        let mut notice = self
            .purge_notice
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let told = notice.get_or_insert_default();
        told.removed += done.removed;
        told.kept = done.kept;
        told.trouble = done.trouble;
    }

    /// Keep what a backup said about the database: damage stays said until a backup works.
    pub fn note_backup(&self, failed: Option<&StoreError>) {
        let mut damage = self.damage.lock().unwrap_or_else(PoisonError::into_inner);
        match failed {
            None => *damage = None,
            Some(StoreError::Damaged(what)) => *damage = Some(what.clone()),
            Some(_) => {}
        }
    }

    /// Why the database is damaged, as the last backup found it.
    #[must_use]
    pub fn database_damage(&self) -> Option<String> {
        self.damage
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What purges did to the backups since this was last asked, to be told once.
    pub fn take_purge_notice(&self) -> Option<PurgedBackups> {
        self.purge_notice
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// A consistent copy of what `conn` reads, made by SQLite itself (`VACUUM INTO`), appearing
/// under its name only once it is whole and passes the integrity check. `keep` removes the
/// backups of `kind` beyond that many, after the new one is in place; a database that fails
/// its check loses none.
fn write_copy_held(
    conn: &Connection,
    db: &Path,
    label: &str,
    schema: Option<usize>,
    keep: Option<(BackupKind, usize)>,
) -> Result<Backup, StoreError> {
    let damaged = |e: StoreError| match e {
        StoreError::Damaged(what) => StoreError::Damaged(format!(
            "{what}. No backup was made, and the older ones are kept"
        )),
        other => other,
    };
    check_integrity(conn).map_err(damaged)?;
    let dir = backups_dir(db);
    private_dir(&dir)?;
    remove_abandoned(&dir, db);
    let taken_ms = now_ms().max(list_backups(db).first().map_or(0, |b| b.taken_ms + 1));
    let schema = schema.map_or_else(String::new, |n| format!("-s{n}"));
    let path = dir.join(format!(
        "{label}-{taken_ms}{schema}{OF}{}",
        database_name(db)
    ));
    let partial = with_suffix(&path, ".partial");
    let written = (|| {
        private_file(&partial)?;
        let target = partial
            .to_str()
            .ok_or_else(|| StoreError::Backup("the path is not UTF-8".to_string()))?;
        conn.execute("VACUUM INTO ?1", [target])?;
        check_integrity(&read_only(&partial)?).map_err(damaged)?;
        fs::File::open(&partial)?.sync_all()?;
        fs::rename(&partial, &path)?;
        Ok::<_, StoreError>(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&partial);
    }
    written?;
    if let Some((kind, keep)) = keep {
        prune(db, kind, keep)?;
    }
    Ok(Backup {
        bytes: fs::metadata(&path)?.len(),
        path,
        kind: match label {
            "auto" => BackupKind::Auto,
            _ => BackupKind::Upgrade,
        },
        taken_ms,
    })
}

/// Remove the finished backups of `kind` beyond the newest `keep`.
fn prune(db: &Path, kind: BackupKind, keep: usize) -> Result<(), StoreError> {
    for old in list_backups(db)
        .into_iter()
        .filter(|b| b.kind == kind && !b.name().starts_with(UPGRADING))
        .skip(keep.max(1))
    {
        fs::remove_file(old.path)?;
    }
    Ok(())
}

/// Remove partial copies that an interrupted backup left: the database's size each, and of no
/// use. One written to in the last hour may still be another process's.
fn remove_abandoned(dir: &Path, db: &Path) {
    let suffix = format!("{OF}{}.partial", database_name(db));
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age.as_secs() > 60 * 60);
        if old && entry.file_name().to_string_lossy().ends_with(&suffix) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// The schema an unfinished upgrade's copy was taken at.
fn upgrading_schema(name: &str) -> Option<usize> {
    let (head, _) = name.strip_prefix(UPGRADING)?.split_once(OF)?;
    head.rsplit_once("-s")?.1.parse().ok()
}

/// The copy taken before the schema of `db`, open as `conn`, is upgraded. An upgrade that
/// fails leaves the database part way: the copy from before its first attempt is the one kept.
pub(super) fn before_upgrade(conn: &Connection, db: &Path) -> Result<(), StoreError> {
    let refuse = |why: String| {
        StoreError::Backup(format!(
            "this workspace needs a schema upgrade, and no backup of it could be made first \
             ({why}). Nothing was changed. Free some disk space or fix {} and open it again",
            backups_dir(db).display()
        ))
    };
    let applied: usize = conn.query_row("SELECT count(*) FROM schema_migrations", [], |row| {
        row.get(0)
    })?;
    let _writing = lock_backups(db).map_err(|e| refuse(e.to_string()))?;
    let unfinished: Vec<Backup> = list_backups(db)
        .into_iter()
        .filter(|b| upgrading_schema(&b.name()).is_some())
        .collect();
    // Part way upgraded: the copy from before the first attempt is the one to go back to.
    // Otherwise the database may have been used since that copy, so a new one is taken.
    if unfinished
        .iter()
        .any(|b| upgrading_schema(&b.name()).is_some_and(|from| from < applied))
    {
        return Ok(());
    }
    let need = size_of(db).saturating_add(UPGRADE_RESERVE_BYTES);
    if let Some(free) = disk::free_bytes(db)
        && free < need
    {
        return Err(refuse(format!(
            "{} MB are free and {} MB are needed",
            free >> 20,
            need >> 20
        )));
    }
    write_copy_held(conn, db, UPGRADING, Some(applied), None).map_err(|e| refuse(e.to_string()))?;
    // Only now that there is a newer one.
    for stale in unfinished {
        fs::remove_file(stale.path)?;
    }
    Ok(())
}

/// Every migration of `db` has succeeded: a copy taken before them is now an ordinary
/// upgrade backup, and only now are older ones pruned. Also run when nothing is pending, for
/// a copy an earlier open could not rename.
pub(super) fn after_upgrade(db: &Path) -> Result<(), StoreError> {
    let unfinished = |b: &Backup| b.name().starts_with(UPGRADING);
    if !list_backups(db).iter().any(unfinished) {
        return Ok(());
    }
    let _writing = lock_backups(db)?;
    for backup in list_backups(db).into_iter().filter(unfinished) {
        let name = backup.name();
        let done = format!(
            "{}{}",
            BackupKind::Upgrade.prefix(),
            &name[UPGRADING.len()..]
        );
        fs::rename(&backup.path, backup.path.with_file_name(done)).map_err(|e| {
            StoreError::Backup(format!(
                "the workspace is upgraded, but the copy made before could not be renamed: \
                 {e}. Fix {} and open it again",
                backups_dir(db).display()
            ))
        })?;
    }
    prune(db, BackupKind::Upgrade, UPGRADES_KEPT)
}

pub(super) fn read_only(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

/// Back up the database `db` now, on a connection of its own, so that recording goes on
/// meanwhile; the oldest automatic backups beyond `keep` are removed.
pub fn back_up(db: &Path, keep: u32) -> Result<Backup, StoreError> {
    let conn = read_only(db)?;
    let _writing = lock_backups(db)?;
    write_copy_held(
        &conn,
        db,
        BackupKind::Auto.prefix(),
        None,
        Some((BackupKind::Auto, keep as usize)),
    )
}

/// [`back_up`] when the settings ask for it: the interval has passed, something was written
/// since the newest backup, and the disk keeps [`super::LOW_DISK_BYTES`] free.
pub fn back_up_if_due(db: &Path, settings: BackupSettings) -> Result<BackupOutcome, StoreError> {
    if !settings.enabled {
        return Ok(BackupOutcome::Disabled);
    }
    let newest = list_backups(db)
        .into_iter()
        .find(|b| b.kind != BackupKind::Replaced);
    if let Some(newest) = newest {
        let interval = i64::from(settings.interval_minutes) * 60_000;
        if now_ms() - newest.taken_ms < interval {
            return Ok(BackupOutcome::NotDue);
        }
        let written = [db.to_path_buf(), with_suffix(db, "-wal")]
            .iter()
            .filter_map(|p| fs::metadata(p).ok()?.modified().ok())
            .filter_map(|t| t.duration_since(UNIX_EPOCH).ok())
            .any(|t| i64::try_from(t.as_millis()).is_ok_and(|ms| ms > newest.taken_ms));
        if !written {
            return Ok(BackupOutcome::Unchanged);
        }
    }
    let need = size_of(db).saturating_add(super::LOW_DISK_BYTES);
    if let Some(free) = disk::free_bytes(db)
        && free < need
    {
        return Ok(BackupOutcome::NoSpace { free, need });
    }
    back_up(db, settings.keep).map(BackupOutcome::Written)
}

fn verify(path: &Path) -> Result<(), StoreError> {
    let conn = read_only(path)?;
    check_integrity(&conn)?;
    refuse_newer_schema(&conn)
}

/// The newest backup of `db` that passes the integrity check and this Penta can open.
#[must_use]
pub fn newest_good_backup(db: &Path) -> Option<Backup> {
    // A replaced database may well be the reason for the restore: offered only when alone.
    let mut backups = list_backups(db);
    backups.sort_by_key(|b| b.kind == BackupKind::Replaced);
    backups.into_iter().find(|b| verify(&b.path).is_ok())
}

/// What to do about the damaged database `db`, to add to the error that names the damage.
pub(super) fn damage_advice(db: &Path) -> String {
    let folder = db.parent().unwrap_or(Path::new(".")).display();
    let salvage = format!(
        "`penta-cli storage salvage --workspace {folder} --into <new folder>` copies what can still \
         be read into a new workspace and leaves this one as it is"
    );
    match newest_good_backup(db) {
        Some(backup) => format!(
            "A good backup taken {} minute(s) ago can be put back with `penta-cli storage restore \
             --workspace {folder} --from {}`. Or {salvage}",
            (now_ms() - backup.taken_ms) / 60_000,
            backup.name()
        ),
        None => format!("There is no good backup of it. {salvage}"),
    }
}

/// Fail when another process, or another store in this one, has `db` open.
fn refuse_in_use(db: &Path) -> Result<(), StoreError> {
    let attempt = Connection::open(db).and_then(|conn| {
        conn.busy_timeout(std::time::Duration::ZERO)?;
        conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;")
    });
    match attempt {
        Err(e)
            if matches!(
                e.sqlite_error_code(),
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
            ) =>
        {
            Err(StoreError::Backup(
                "the workspace is open: close Penta and its proxy, then restore".to_string(),
            ))
        }
        // A damaged database is what a restore replaces.
        _ => Ok(()),
    }
}

/// Put the backup `from` in place of the database `db`. The database that was there is moved
/// into the backups folder, not deleted; its new path is returned. The workspace must be closed.
/// A restore that stopped half way is finished by running it again.
pub fn restore_backup(db: &Path, from: &Path) -> Result<PathBuf, StoreError> {
    let name = database_name(from);
    if let Some(of) = database_of(&name)
        && of != database_name(db)
    {
        return Err(StoreError::Backup(format!(
            "{name} is a backup of {of}, not of {}: it was not restored",
            database_name(db)
        )));
    }
    verify(from)
        .map_err(|e| StoreError::Backup(format!("{} cannot be restored: {e}", from.display())))?;
    let incoming = with_suffix(db, RESTORING);
    // There is a database to lose: here, or moved aside by a restore that stopped.
    let replaces = db.exists() || incoming.is_file();
    // Looking would make an empty one.
    if db.exists() {
        refuse_in_use(db)?;
    }
    private_dir(&backups_dir(db))?;
    let incoming_log = with_suffix(&incoming, "-wal");
    let aside = replaced_path(db);
    let put = (|| {
        let _ = fs::remove_file(&incoming);
        let mut copy = private_file(&incoming)?;
        std::io::copy(&mut fs::File::open(from)?, &mut copy)?;
        copy.sync_all()?;
        // A replaced database may have left a log beside it, which is part of it.
        let log = with_suffix(from, "-wal");
        let _ = fs::remove_file(&incoming_log);
        if log.exists() {
            fs::copy(&log, &incoming_log)?;
        }
        // The database goes first: from then until the new one is there, nothing opens the
        // workspace (see [`refuse_unfinished_restore`]). Its log goes with it: left in place,
        // it would be read into the new one.
        let mut files = database_files(db, &aside);
        if incoming_log.exists() {
            files.push((incoming_log.clone(), with_suffix(db, "-wal")));
        }
        files.push((incoming.clone(), db.to_path_buf()));
        rename_all(&files)
    })();
    // While a database that was moved aside is not back, the copy is what says so.
    if put.is_err() && (db.exists() || !replaces) {
        let _ = fs::remove_file(&incoming);
        let _ = fs::remove_file(&incoming_log);
    }
    put?;
    Ok(aside)
}

/// Copy what can still be read of the workspace in `root` into a new workspace in `into`,
/// which must be empty or not exist. The damaged database is only read, from a copy of it. In a
/// folder with two databases, that is the workspace's; the other is not copied.
pub fn salvage_workspace(root: &Path, into: &Path) -> Result<SalvageReport, StoreError> {
    if fs::read_dir(into).is_ok_and(|mut d| d.next().is_some()) {
        return Err(StoreError::Backup(format!(
            "{} is not empty",
            into.display()
        )));
    }
    let db = workspace_database(root);
    let new_db = workspace_database(into);
    let name = db
        .file_name()
        .ok_or_else(|| StoreError::Backup("no database to salvage".to_string()))?;
    if !db.is_file() {
        return Err(StoreError::Backup(format!(
            "no database at {}",
            db.display()
        )));
    }
    // Before anything is written: what this build does not know, it would leave behind. A
    // database too damaged to say is what salvage is for.
    if let Err(newer @ StoreError::NewerSchema { .. }) =
        read_only(&db).and_then(|conn| refuse_newer_schema(&conn))
    {
        return Err(newer);
    }
    private_dir(into)?;
    // An empty folder that was there already may be open to others.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(into, fs::Permissions::from_mode(0o700))?;
    }
    copy_files(root, into)?;
    let work = into.join(".salvage");
    private_dir(&work)?;
    let copy = work.join(name);
    fs::copy(&db, &copy)?;
    let wal = with_suffix(&db, "-wal");
    if wal.exists() {
        fs::copy(&wal, with_suffix(&copy, "-wal"))?;
    }
    // The rows go into the schema they were written for, so that the migrations which rewrite
    // rows run over them when the new workspace is then upgraded.
    let applied = read_only(&copy).and_then(|conn| applied_migrations_of(&conn));
    let known = applied.is_ok();
    let report = WorkspaceStore::create_with_migrations(&new_db, applied.ok().as_deref())
        .and_then(|()| copy_rows(&copy, &new_db));
    fs::remove_dir_all(&work)?;
    let mut report = report?;
    if !known {
        report.damaged.push("schema_migrations".to_string());
    }
    drop(WorkspaceStore::open_upgrading(&new_db)?);
    Ok(report)
}

fn applied_migrations_of(conn: &Connection) -> Result<Vec<String>, StoreError> {
    conn.prepare("SELECT name FROM schema_migrations")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()
        .map_err(StoreError::from)
}

/// Everything of the workspace `root` but its databases and backups, into `into`. Bodies never
/// change, so they are linked rather than copied where the disk allows it.
fn copy_files(root: &Path, into: &Path) -> Result<(), StoreError> {
    let mut pending = vec![PathBuf::new()];
    while let Some(rel) = pending.pop() {
        for entry in fs::read_dir(root.join(&rel))? {
            let entry = entry?;
            let from = entry.path();
            let rel = rel.join(entry.file_name());
            let kind = entry.file_type()?;
            // What starts with its name is a part of it, or what a stopped restore left.
            let database = DATABASE_NAMES.iter().any(|name| {
                rel.to_str()
                    .and_then(|rel| rel.strip_prefix(name))
                    .is_some_and(|rest| ["", "-wal", "-shm", RESTORING].contains(&rest))
            });
            // The new folder may lie inside the old one.
            let leftover = entry
                .file_name()
                .to_string_lossy()
                .starts_with(crate::archive::RESTORE_PREFIX);
            if database || leftover || rel == Path::new(BACKUPS_DIR) || from == into {
                continue;
            }
            let to = into.join(&rel);
            if kind.is_dir() {
                private_dir(&to)?;
                pending.push(rel);
            } else if kind.is_file()
                && (!rel.starts_with("blobs") || fs::hard_link(&from, &to).is_err())
            {
                fs::copy(&from, &to)?;
            }
        }
    }
    Ok(())
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn columns(conn: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    conn.prepare("SELECT name FROM pragma_table_info(?1)")?
        .query_map([table], |row| row.get(0))?
        .collect()
}

fn copy_rows(from: &Path, to: &Path) -> Result<SalvageReport, StoreError> {
    let source = Connection::open(from)?;
    let mut target = Connection::open(to)?;
    target.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let tables: Vec<(String, bool)> = target
        .prepare(
            "SELECT name, sql LIKE 'CREATE VIRTUAL%' FROM sqlite_master
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations'",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    // A virtual table's own tables are filled by writing to it.
    let shadow = |name: &str| {
        tables
            .iter()
            .any(|(v, is_virtual)| *is_virtual && name.starts_with(&format!("{v}_")))
    };
    let mut report = SalvageReport::default();
    let tx = target.transaction()?;
    for (table, is_virtual) in tables.iter().filter(|(name, _)| !shadow(name)) {
        let (read, mut whole) = copy_table(&source, &tx, table, *is_virtual, &mut report.rows)
            .unwrap_or((false, false));
        whole &= read;
        if !whole {
            report.damaged.push(table.clone());
        }
    }
    tx.commit()?;
    Ok(report)
}

/// Copy the rows of `table` in rowid order, stepping over what cannot be read. Returns whether
/// the table could be read at all, and whether every row arrived.
fn copy_table(
    source: &Connection,
    target: &Connection,
    table: &str,
    is_virtual: bool,
    rows_copied: &mut u64,
) -> rusqlite::Result<(bool, bool)> {
    let ours = columns(target, table)?;
    let theirs = columns(source, table)?;
    // A table an older workspace does not have yet holds nothing to lose.
    if theirs.is_empty() {
        let listed = source.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name = ?1",
            [table],
            |row| row.get::<_, i64>(0),
        )?;
        return Ok((listed == 0, listed == 0));
    }
    let shared: Vec<String> = ours
        .into_iter()
        .filter(|c| theirs.contains(c))
        .map(|c| quoted(&c))
        .collect();
    let list = shared.join(", ");
    let name = quoted(table);
    let marks = vec!["?"; shared.len()].join(", ");
    let has_rowid = source
        .prepare(&format!("SELECT rowid FROM {name} LIMIT 0"))
        .is_ok();
    let (select, rowid_column, rowid_mark) = if has_rowid {
        // Not through an index, which may itself be damaged.
        let hint = if is_virtual { "" } else { "NOT INDEXED" };
        (
            format!("SELECT {list}, rowid FROM {name} {hint} WHERE rowid > ?1 ORDER BY rowid"),
            "rowid, ",
            "?, ",
        )
    } else {
        (format!("SELECT {list} FROM {name}"), "", "")
    };
    let mut read = source.prepare(&select)?;
    let mut write = target.prepare(&format!(
        "INSERT OR REPLACE INTO {name} ({rowid_column}{list}) VALUES ({rowid_mark}{marks})"
    ))?;
    let width = shared.len();
    let mut whole = true;
    let mut last = i64::MIN;
    let mut step: i64 = 1;
    loop {
        let params: &[i64] = if has_rowid { &[last] } else { &[] };
        let failed = match read.query(params_from_iter(params)) {
            Ok(mut rows) => loop {
                match rows.next() {
                    Ok(Some(row)) => {
                        let mut values = Vec::with_capacity(width + 1);
                        if has_rowid {
                            last = row.get(width)?;
                            values.push(rusqlite::types::Value::Integer(last));
                        }
                        step = 1;
                        let got: rusqlite::Result<Vec<rusqlite::types::Value>> =
                            (0..width).map(|i| row.get(i)).collect();
                        match got.and_then(|got| {
                            values.extend(got);
                            write.execute(params_from_iter(values.iter()))
                        }) {
                            Ok(_) => *rows_copied += 1,
                            Err(_) => whole = false,
                        }
                    }
                    Ok(None) => break false,
                    Err(_) => break true,
                }
            },
            Err(_) => true,
        };
        if !failed {
            break;
        }
        whole = false;
        // Step over the damage, twice as far each time nothing could be read.
        last = last.max(0).saturating_add(step);
        step = step.saturating_mul(2);
        if !has_rowid || step > 1 << 40 {
            break;
        }
    }
    Ok((true, whole))
}

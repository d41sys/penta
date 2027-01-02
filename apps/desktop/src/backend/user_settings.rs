//! The person's settings file on disk: read at start-up, written when Settings changes a
//! group, and read again when any editor saves it.
//!
//! The file belongs to the person, not to a workspace: `~/.penta/settings.json`. A headless run
//! keeps its own beside the workspace's data, so what it shows never depends on whose machine
//! it runs on.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use notify::{RecursiveMode, Watcher};
use serde::Serialize;
use serde::de::DeserializeOwned;
use settings::SETTING_GROUPS;
use settings::file::{FILE_NAME, SettingsFile};

/// How long the file must be quiet before a change to it is read: an editor's save is often
/// several writes.
const SETTLE: Duration = Duration::from_millis(120);

/// Where the settings file is: beside the workspace's data in a headless run, else in the
/// person's Penta folder.
pub fn settings_path(headless: bool, workspace_dir: Option<&Path>) -> Option<PathBuf> {
    if headless {
        return workspace_dir.map(|dir| dir.join(FILE_NAME));
    }
    os::AppDirs::from_env().map(|dirs| dirs.config_dir.join(FILE_NAME))
}

/// A write in the background that failed, for the window to say.
#[derive(Debug, Default)]
struct Unsaved {
    why: Mutex<Option<String>>,
    /// Wakes the thread that watches the file, while there is one.
    watch: Mutex<Weak<Sender<()>>>,
}

impl Unsaved {
    fn why(&self) -> MutexGuard<'_, Option<String>> {
        self.why.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn watch(&self) -> MutexGuard<'_, Weak<Sender<()>>> {
        self.watch.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the watching thread when there is a failure to tell.
    fn tell(&self) {
        if self.why().is_some()
            && let Some(watch) = self.watch().upgrade()
        {
            let _ = watch.send(());
        }
    }
}

/// The settings file and what was last read from it.
#[derive(Debug)]
pub struct UserSettings {
    path: Option<PathBuf>,
    file: SettingsFile,
    /// Why the file on disk does not read. While set the file is left as the person wrote it.
    broken: Option<String>,
    /// Off the UI thread when there is a window; a headless run writes in place.
    writer: Option<Sender<String>>,
    /// Writes handed to the writer and not on disk yet.
    unwritten: Arc<AtomicUsize>,
    unsaved: Arc<Unsaved>,
    /// The file was made from what an earlier build kept, each group written whole.
    imported: bool,
}

impl Default for UserSettings {
    /// Settings kept in memory only: every group at its default.
    fn default() -> UserSettings {
        UserSettings {
            path: None,
            file: SettingsFile::default(),
            broken: None,
            writer: None,
            unwritten: Arc::new(AtomicUsize::new(0)),
            unsaved: Arc::default(),
            imported: false,
        }
    }
}

impl UserSettings {
    /// Read the file at `path`. A file that is not there yet starts from what `legacy` (the
    /// workspace's `kv`, where earlier builds kept each group) has, and is written at once.
    pub fn open(
        path: Option<PathBuf>,
        legacy: impl Fn(&str) -> Option<String>,
        background: bool,
    ) -> UserSettings {
        let mut settings = UserSettings {
            path,
            ..UserSettings::default()
        };
        let Some(path) = settings.path.clone() else {
            return settings;
        };
        if background {
            settings.writer = Some(spawn_writer(
                path.clone(),
                settings.unwritten.clone(),
                settings.unsaved.clone(),
            ));
        }
        match fs::read_to_string(&path) {
            Ok(text) => match SettingsFile::parse(&text) {
                Ok(file) => settings.file = file,
                Err(e) => settings.broken = Some(e.to_string()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let file = imported(&legacy);
                if file != settings.file {
                    settings.file = file;
                    settings.imported = true;
                    settings.write();
                }
            }
            Err(e) => settings.broken = Some(format!("{FILE_NAME}: {e}")),
        }
        settings
    }

    /// Whether the file was just made from an earlier build's settings, once: the caller
    /// writes each group back so only what differs from the defaults stays.
    pub fn take_imported(&mut self) -> bool {
        std::mem::take(&mut self.imported)
    }

    /// Where the file is; `None` when the settings live in memory only.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Why the file on disk does not read, if it does not.
    pub fn broken(&self) -> Option<&str> {
        self.broken.as_deref()
    }

    /// What the file changes in group `id`, as written; `None` when it changes nothing there.
    pub fn changed(&self, id: &str) -> Option<&serde_json::Value> {
        self.file.changed(id)
    }

    /// Group `id`, and why any of its settings does not read (each is then at its default).
    pub fn group<T: DeserializeOwned + Default>(&self, id: &str) -> (T, Option<String>) {
        let (value, problems) = self.file.group(id);
        let said: Vec<String> = problems.iter().map(ToString::to_string).collect();
        (value, (!said.is_empty()).then(|| said.join("; ")))
    }

    /// Write `value` as group `id`.
    pub fn set<T: Serialize + Default>(&mut self, id: &str, value: &T) -> Result<(), String> {
        self.writable()?;
        let before = self.file.text().to_string();
        self.file.set_group(id, value).map_err(|e| e.to_string())?;
        if self.file.text() != before {
            self.write();
        }
        Ok(())
    }

    /// Put every group in `ids` back at its defaults.
    pub fn reset(&mut self, ids: &[&str]) -> Result<(), String> {
        self.writable()?;
        let before = self.file.text().to_string();
        for id in ids {
            self.file.remove_group(id).map_err(|e| e.to_string())?;
        }
        if self.file.text() != before {
            self.write();
        }
        Ok(())
    }

    /// Put the file on disk if it is not there yet, so it can be shown and edited.
    pub fn ensure_on_disk(&mut self) {
        if self.broken.is_none() && self.path.as_deref().is_some_and(|path| !path.exists()) {
            self.write();
        }
    }

    /// Read the file again. `Ok(true)` when what it says changed; an error leaves the settings
    /// as they were last read. A write that failed since is said first, once.
    pub fn reload(&mut self) -> Result<bool, String> {
        let Some(path) = self.path.as_deref() else {
            return Ok(false);
        };
        if let Some(e) = self.unsaved.why().take() {
            return Err(crate::i18n::format("settings.file_not_saved", &[("e", &e)]));
        }
        if self.unwritten.load(Ordering::Acquire) > 0 {
            // Our own write is on its way: what is on disk now is older than what is in memory.
            return Ok(false);
        }
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("{FILE_NAME}: {e}")),
        };
        if self.broken.is_none() && text == self.file.text() {
            return Ok(false);
        }
        match SettingsFile::parse(&text) {
            Ok(file) => {
                let changed = self.broken.take().is_some() || file != self.file;
                self.file = file;
                Ok(changed)
            }
            Err(e) => {
                let reason = e.to_string();
                let news = self.broken.as_deref() != Some(reason.as_str());
                self.broken = Some(reason.clone());
                if news { Err(reason) } else { Ok(false) }
            }
        }
    }

    /// Call `changed` (from another thread) each time the file settles after a change on disk,
    /// and when a write in the background failed. The watch lasts as long as the returned guard.
    pub fn watch(&self, changed: impl Fn() + Send + 'static) -> Option<WatchGuard> {
        let path = self.path.clone()?;
        let dir = path.parent()?.to_path_buf();
        fs::create_dir_all(&dir).ok()?;
        let (tx, rx) = mpsc::channel::<()>();
        // Held by the watcher alone, so that the thread ends with it.
        let tx = Arc::new(tx);
        *self.unsaved.watch() = Arc::downgrade(&tx);
        let mut watcher = notify::recommended_watcher(move |ev: notify::Result<notify::Event>| {
            // An editor may write in place, or write a sibling and rename it over the file.
            if ev.is_ok_and(|ev| ev.paths.iter().any(|p| p.file_name() == path.file_name())) {
                let _ = tx.send(());
            }
        })
        .ok()?;
        watcher.watch(&dir, RecursiveMode::NonRecursive).ok()?;
        thread::Builder::new()
            .name("settings-watch".to_string())
            .spawn(move || {
                while rx.recv().is_ok() {
                    loop {
                        match rx.recv_timeout(SETTLE) {
                            Ok(()) => {}
                            Err(RecvTimeoutError::Timeout) => break,
                            Err(RecvTimeoutError::Disconnected) => return,
                        }
                    }
                    changed();
                }
            })
            .ok()?;
        self.unsaved.tell();
        Some(WatchGuard { _watcher: watcher })
    }

    fn writable(&self) -> Result<(), String> {
        match &self.broken {
            Some(reason) => Err(format!("{reason}. Fix the file, then change the setting.")),
            None => Ok(()),
        }
    }

    fn write(&mut self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let text = self.file.text().to_string();
        if let Some(writer) = &self.writer {
            self.unwritten.fetch_add(1, Ordering::AcqRel);
            if writer.send(text).is_err() {
                self.unwritten.fetch_sub(1, Ordering::AcqRel);
            }
        } else if let Err(e) = write_file(path, &text) {
            eprintln!("could not write {}: {e}", path.display());
        }
    }
}

/// Keeps the file watched; dropping it stops the watch.
pub struct WatchGuard {
    _watcher: notify::RecommendedWatcher,
}

impl std::fmt::Debug for WatchGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WatchGuard")
    }
}

/// A new file holding what `legacy` has for each group.
fn imported(legacy: &impl Fn(&str) -> Option<String>) -> SettingsFile {
    let mut file = SettingsFile::default();
    for group in SETTING_GROUPS {
        let Some(value) = legacy(group.legacy_kv)
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        else {
            continue;
        };
        // Written whole: each group's own default is taken out the first time it is saved.
        let _ = file.set_group(group.id, &Imported(value));
    }
    file
}

/// A group's value as an earlier build stored it. Its default is a value no group has, so all
/// of it is written.
#[derive(Serialize)]
#[serde(transparent)]
struct Imported(serde_json::Value);

impl Default for Imported {
    fn default() -> Imported {
        Imported(serde_json::Value::Null)
    }
}

/// The thread that puts each new text on disk, in order, skipping the ones a later one replaced.
fn spawn_writer(
    path: PathBuf,
    unwritten: Arc<AtomicUsize>,
    unsaved: Arc<Unsaved>,
) -> Sender<String> {
    let (tx, rx) = mpsc::channel::<String>();
    let spawned = thread::Builder::new()
        .name("settings-write".to_string())
        .spawn(move || {
            while let Ok(mut text) = rx.recv() {
                let mut taken = 1;
                while let Ok(later) = rx.try_recv() {
                    text = later;
                    taken += 1;
                }
                let failed = write_file(&path, &text).err();
                if let Some(e) = &failed {
                    eprintln!("could not write {}: {e}", path.display());
                }
                *unsaved.why() = failed.map(|e| e.to_string());
                unwritten.fetch_sub(taken, Ordering::AcqRel);
                unsaved.tell();
            }
        });
    if let Err(e) = spawned {
        eprintln!("could not start the settings writer: {e}");
    }
    tx
}

/// Replace the file at `path` with `text` in one step, readable by the person alone.
fn write_file(path: &Path, text: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("the settings path has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(text.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|err| err.error)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[derive(Clone, Debug, PartialEq, Serialize, serde::Deserialize)]
    #[serde(default)]
    struct Look {
        size: u32,
        dark: bool,
    }

    impl Default for Look {
        fn default() -> Look {
            Look {
                size: 13,
                dark: false,
            }
        }
    }

    fn wait_for(what: &str, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(10), "{what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn the_background_writer_puts_the_last_change_on_disk_and_it_is_not_read_back_as_news() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("home").join(FILE_NAME);
        let mut settings = UserSettings::open(Some(path.clone()), |_| None, true);
        assert!(!path.exists(), "nothing is written until a setting changes");
        for size in 14..40 {
            let look = Look { size, dark: true };
            settings.set("look", &look).unwrap();
        }
        wait_for("the writer to finish", || {
            settings.unwritten.load(Ordering::Acquire) == 0
        });
        let on_disk = SettingsFile::parse(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            on_disk.group::<Look>("look").0,
            Look {
                size: 39,
                dark: true
            }
        );
        assert_eq!(
            settings.reload(),
            Ok(false),
            "our own write is not a change"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn a_write_that_failed_in_the_background_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let mut settings = UserSettings::open(Some(path.clone()), |_| None, true);
        // A folder in its place: the file cannot be put there.
        fs::create_dir(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        let _guard = settings
            .watch(move || {
                let _ = tx.send(());
            })
            .expect("the folder can be watched");
        let look = Look {
            size: 20,
            dark: true,
        };
        settings.set("look", &look).unwrap();
        loop {
            rx.recv_timeout(Duration::from_secs(10))
                .expect("the failure is told");
            if let Err(said) = settings.reload() {
                assert!(said.contains("not saved"), "{said}");
                break;
            }
        }
    }

    #[test]
    fn a_save_from_another_program_is_noticed_once_it_settles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let mut settings = UserSettings::open(Some(path.clone()), |_| None, false);
        let (tx, rx) = mpsc::channel();
        let _guard = settings
            .watch(move || {
                let _ = tx.send(());
            })
            .expect("the folder can be watched");
        // An editor's save: a sibling file renamed over the settings file.
        let sibling = dir.path().join(".settings.json.swp");
        fs::write(&sibling, "{ \"look\": { \"dark\": true } }").unwrap();
        fs::rename(&sibling, &path).unwrap();
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the change is reported");
        assert_eq!(settings.reload(), Ok(true));
        assert!(settings.group::<Look>("look").0.dark);
        assert!(settings.changed("look").is_some() && settings.changed("other").is_none());
    }

    #[test]
    fn a_group_that_does_not_read_keeps_its_default_and_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        fs::write(&path, r#"{ "look": { "size": "big" }, "other": [1] }"#).unwrap();
        let settings = UserSettings::open(Some(path), |_| None, false);
        let (look, why) = settings.group::<Look>("look");
        assert_eq!(look, Look::default());
        assert!(why.is_some_and(|why| why.contains("\"look\"")));
        assert_eq!(settings.group::<Vec<u8>>("other"), (vec![1], None));
    }
}

//! Workspace catalog (`~/.penta/desktop.json`) and workspace directory creation.
//!
//! Pure-Rust workspace catalog backing the Workspace Gate and in-process workspace switcher.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

use domain::init_workspace;
use serde::{Deserialize, Serialize};

const MAX_RECENT: usize = 10;

/// Persistent desktop workspace selection and MRU history stored at `~/.penta/desktop.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct WorkspaceCatalog {
    pub current: PathBuf,
    pub recent: Vec<RecentWorkspace>,
    /// Set when the operator picked a workspace and restarted; the next launch skips the chooser
    /// once.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub skip_chooser_once: bool,
}

/// One recently opened workspace entry in [`WorkspaceCatalog::recent`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RecentWorkspace {
    pub path: PathBuf,
    /// The workspace's own name (its manifest's).
    pub name: String,
    /// A name the person gave it here; shown instead of [`RecentWorkspace::name`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub opened_at_ms: i64,
}

impl RecentWorkspace {
    /// The name to show: the person's, else the workspace's own.
    pub fn title(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }
}

/// Location of Penta's shared desktop catalog (`~/.penta/desktop.json`).
pub fn desktop_config_path() -> Option<PathBuf> {
    os::AppDirs::from_env()
        .filter(|dirs| dirs.config_dir.is_absolute())
        .map(|dirs| dirs.config_dir.join("desktop.json"))
}

impl WorkspaceCatalog {
    /// Load the catalog from `path`, falling back to [`WorkspaceCatalog::default`] when missing
    /// or unreadable.
    pub fn load(path: &Path) -> Self {
        match Self::read(path) {
            Ok(catalog) => catalog,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                eprintln!("could not read Penta desktop config: {err}");
                Self::default()
            }
        }
    }

    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(io::Error::other("desktop config must be a regular file"));
        }
        let file = File::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
        }
        let mut catalog: Self = serde_json::from_reader(BufReader::new(file))?;
        let mut seen = BTreeSet::new();
        catalog.recent.retain(|entry| {
            seen.len() < MAX_RECENT && entry.path.is_absolute() && seen.insert(entry.path.clone())
        });
        Ok(catalog)
    }

    /// Atomically write the catalog to `path` with private (`0o600`) permissions on Unix.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("desktop config path has no parent directory"))?;
        fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        serde_json::to_writer_pretty(file.as_file_mut(), self)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|err| err.error)?;
        Ok(())
    }

    /// Mark `folder` (`name`) as the current workspace and move it to the front of [`Self::recent`].
    pub fn select(&mut self, folder: &Path, name: &str, opened_at_ms: i64) {
        self.current = folder.to_path_buf();
        let alias = self
            .recent
            .iter()
            .find(|e| e.path == folder)
            .and_then(|e| e.alias.clone());
        self.forget(folder);
        self.recent.insert(
            0,
            RecentWorkspace {
                path: folder.to_path_buf(),
                name: name.to_owned(),
                alias,
                opened_at_ms,
            },
        );
        self.recent.truncate(MAX_RECENT);
    }

    /// Put `folder` (`name`) in the list, after the others, when it is not in it: a workspace
    /// that was open before it was ever listed.
    pub fn keep(&mut self, folder: &Path, name: &str, opened_at_ms: i64) {
        if self.recent.iter().any(|e| e.path == folder) {
            return;
        }
        self.recent.push(RecentWorkspace {
            path: folder.to_path_buf(),
            name: name.to_owned(),
            alias: None,
            opened_at_ms,
        });
        self.recent.truncate(MAX_RECENT);
    }

    /// Give the workspace at `path` the name `alias`; an empty one takes it back.
    pub fn rename(&mut self, path: &Path, alias: &str) {
        let alias = alias.trim();
        if let Some(e) = self.recent.iter_mut().find(|e| e.path == path) {
            e.alias = (!alias.is_empty() && alias != e.name).then(|| alias.to_owned());
        }
    }

    /// Consume the one-shot skip-chooser flag.
    pub fn take_skip_chooser(&mut self) -> bool {
        std::mem::take(&mut self.skip_chooser_once)
    }

    /// Remove `path` from the recent workspace list without clearing [`Self::current`].
    pub fn forget(&mut self, path: &Path) {
        self.recent.retain(|entry| entry.path != path);
    }

    /// Return the MRU list of recent workspaces.
    pub fn list_recent(&self) -> &[RecentWorkspace] {
        &self.recent
    }
}

/// Verify that `path` either does not exist yet or is an empty directory.
pub fn require_empty_dir(path: &Path) -> Result<(), String> {
    match fs::read_dir(path) {
        Ok(mut entries) => match entries.next() {
            None => Ok(()),
            Some(Ok(_)) => Err(format!(
                "Choose an empty directory: '{}' is not empty.",
                path.display()
            )),
            Some(Err(err)) => Err(err.to_string()),
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("Cannot inspect '{}': {err}", path.display())),
    }
}

/// The field of the new-workspace form an error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateField {
    Path,
    Name,
}

/// Why a workspace was not created, and which field to fix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateError {
    pub field: CreateField,
    pub message: String,
}

impl CreateError {
    fn path(message: impl Into<String>) -> CreateError {
        CreateError {
            field: CreateField::Path,
            message: message.into(),
        }
    }
}

/// The person's home: the folder Penta's own folder is in.
pub fn home_folder() -> Option<PathBuf> {
    desktop_config_path()?
        .parent()?
        .parent()
        .map(Path::to_path_buf)
}

/// Where a new workspace named `name` goes unless the person says otherwise: a folder of
/// that name under `root`, numbered until it is one [`create_workspace_dir`] takes. `None`
/// when the name leaves nothing to name a folder with.
///
/// # Errors
/// Why no folder can be proposed: the name is too long, `root` is a file, or every numbered
/// folder holds something.
pub fn proposed_folder(root: &Path, name: &str) -> Result<Option<PathBuf>, String> {
    let safe: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '-',
            c if c.is_control() => '-',
            c => c,
        })
        .collect();
    let safe = safe.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if safe.is_empty() {
        return Ok(None);
    }
    // What file systems take for one name, less the room for a number. Asked here: while
    // `root` does not exist yet, looking the folder up does not say.
    if safe.len() > 250 {
        return Err("The name is too long for a folder.".to_owned());
    }
    if root.is_file() {
        return Err(format!("'{}' is a file, not a folder.", root.display()));
    }
    let mut last = String::new();
    for n in 1..100 {
        let folder = match n {
            1 => root.join(safe),
            n => root.join(format!("{safe} {n}")),
        };
        match require_empty_dir(&folder) {
            Ok(()) => return Ok(Some(folder)),
            // Taken: try the next number.
            Err(err) if folder.exists() => last = err,
            Err(err) => return Err(err),
        }
    }
    Err(last)
}

/// Create and initialize a named Penta workspace at `path`, returning its canonical path.
pub fn create_workspace_dir(path: &Path, name: &str) -> Result<PathBuf, CreateError> {
    if !path.is_absolute() {
        return Err(CreateError::path("Enter an absolute folder path."));
    }
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(CreateError {
            field: CreateField::Name,
            message: "Enter a name without control characters.".to_owned(),
        });
    }
    require_empty_dir(path).map_err(CreateError::path)?;
    init_workspace(path, name, &[])
        .map_err(|err| CreateError::path(format!("Cannot create workspace: {err}")))?;
    path.canonicalize()
        .map_err(|err| CreateError::path(err.to_string()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use domain::{WorkspaceLayout, load_manifest};

    #[test]
    fn a_proposed_folder_stays_under_its_root_and_is_never_one_that_holds_something() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Penta");
        assert_eq!(
            proposed_folder(&root, "Acme web"),
            Ok(Some(root.join("Acme web")))
        );
        assert_eq!(
            proposed_folder(&root, "../a/b"),
            Ok(Some(root.join("-a-b")))
        );
        assert_eq!(proposed_folder(&root, " .. "), Ok(None));
        assert!(proposed_folder(&root, &"a".repeat(300)).is_err());
        let file = temp.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(
            proposed_folder(&file, "Acme")
                .unwrap_err()
                .contains("is a file")
        );

        create_workspace_dir(&root.join("Acme web"), "Acme web").unwrap();
        assert_eq!(
            proposed_folder(&root, "Acme web"),
            Ok(Some(root.join("Acme web 2")))
        );
    }

    #[test]
    fn catalog_round_trips_with_private_permissions() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join(".penta/desktop.json");
        let dir = create_workspace_dir(&temp.path().join("client"), "Client Review").unwrap();
        let mut catalog = WorkspaceCatalog::default();
        catalog.select(&dir, "Client Review", 123);
        catalog.save(&config_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                config_path.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let loaded = WorkspaceCatalog::load(&config_path);
        assert_eq!(loaded.current, dir);
        assert_eq!(
            loaded.list_recent(),
            &[RecentWorkspace {
                path: dir,
                name: "Client Review".into(),
                alias: None,
                opened_at_ms: 123,
            }]
        );
    }

    #[test]
    fn a_renamed_workspace_keeps_its_name_when_opened_again_and_can_take_its_own_back() {
        let a = Path::new("/w/a");
        let b = Path::new("/w/b");
        let mut catalog = WorkspaceCatalog::default();
        catalog.select(a, "Alpha", 1);
        catalog.keep(b, "Beta", 2);
        catalog.keep(a, "Alpha again", 3);
        assert_eq!(
            catalog.list_recent().len(),
            2,
            "kept once, after the others"
        );
        assert_eq!(catalog.list_recent()[1].title(), "Beta");

        catalog.rename(a, "  Client  ");
        assert_eq!(catalog.list_recent()[0].title(), "Client");
        catalog.select(b, "Beta", 4);
        catalog.select(a, "Alpha", 5);
        assert_eq!(catalog.list_recent()[0].title(), "Client");
        catalog.rename(a, "");
        assert_eq!(catalog.list_recent()[0].title(), "Alpha");
    }

    #[test]
    fn catalog_keeps_ten_distinct_recent_workspaces_and_forgets() {
        let temp = tempfile::tempdir().unwrap();
        let mut catalog = WorkspaceCatalog::default();
        for index in 0..11 {
            let name = format!("Project {index}");
            let path = create_workspace_dir(&temp.path().join(&name), &name).unwrap();
            catalog.select(&path, &name, index);
        }
        let reopened = temp.path().join("Project 4").canonicalize().unwrap();
        catalog.select(&reopened, "Project 4", 20);
        let names: Vec<_> = catalog
            .list_recent()
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "Project 4",
                "Project 10",
                "Project 9",
                "Project 8",
                "Project 7",
                "Project 6",
                "Project 5",
                "Project 3",
                "Project 2",
                "Project 1",
            ]
        );
        assert_eq!(catalog.list_recent()[0].opened_at_ms, 20);

        catalog.forget(&reopened);
        assert_eq!(catalog.current, reopened);
        assert!(
            catalog
                .list_recent()
                .iter()
                .all(|entry| entry.path != reopened)
        );
    }

    #[test]
    fn catalog_load_missing_or_corrupt_returns_default() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing.json");
        assert_eq!(
            WorkspaceCatalog::load(&missing),
            WorkspaceCatalog::default()
        );

        let corrupt = temp.path().join("corrupt.json");
        fs::write(&corrupt, "{not json").unwrap();
        assert_eq!(
            WorkspaceCatalog::load(&corrupt),
            WorkspaceCatalog::default()
        );
    }

    #[test]
    fn skip_chooser_flag_survives_one_restart_only() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join(".penta/desktop.json");
        let catalog = WorkspaceCatalog {
            skip_chooser_once: true,
            ..WorkspaceCatalog::default()
        };
        catalog.save(&config_path).unwrap();

        let mut next_launch = WorkspaceCatalog::load(&config_path);
        assert!(next_launch.take_skip_chooser());
        next_launch.save(&config_path).unwrap();
        assert!(
            !fs::read_to_string(&config_path)
                .unwrap()
                .contains("skip_chooser_once")
        );

        let mut later_launch = WorkspaceCatalog::load(&config_path);
        assert!(!later_launch.take_skip_chooser());
    }

    #[test]
    fn create_workspace_dir_validates_and_initializes_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let field = |r: Result<PathBuf, CreateError>| r.unwrap_err().field;
        assert_eq!(
            field(create_workspace_dir(Path::new("relative/dir"), "Name")),
            CreateField::Path
        );
        assert_eq!(
            field(create_workspace_dir(&temp.path().join("empty-name"), "   ")),
            CreateField::Name
        );
        assert_eq!(
            field(create_workspace_dir(
                &temp.path().join("ctrl-name"),
                "Bad\nName"
            )),
            CreateField::Name
        );

        let non_empty = temp.path().join("non-empty");
        fs::create_dir(&non_empty).unwrap();
        fs::write(non_empty.join("file.txt"), "hello").unwrap();
        assert!(create_workspace_dir(&non_empty, "Non Empty").is_err());

        let target = temp.path().join("audit");
        let created = create_workspace_dir(&target, "  Quarterly Audit  ").unwrap();
        assert_eq!(created, target.canonicalize().unwrap());
        let manifest = load_manifest(&WorkspaceLayout::from_root(&created)).unwrap();
        assert_eq!(manifest.name, "Quarterly Audit");
        assert_eq!(manifest.api_version, "penta/v1");
        // Calling again on the initialized (non-empty) directory must fail.
        assert!(create_workspace_dir(&created, "Another Name").is_err());
    }
}

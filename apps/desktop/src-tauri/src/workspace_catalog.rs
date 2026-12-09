use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

use penta_core::{BlobStore, WorkspaceLayout, WorkspaceStore, init_workspace, load_manifest};
use serde::{Deserialize, Serialize};

const MAX_RECENT: usize = 10;

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct WorkspaceCatalog {
    pub current: PathBuf,
    pub recent: Vec<RecentWorkspace>,
    /// Set when the operator picked the workspace and Penta restarted to open it; the next
    /// launch skips the workspace chooser once.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub skip_chooser_once: bool,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct RecentWorkspace {
    pub path: PathBuf,
    pub name: String,
    pub opened_at_ms: i64,
}

pub(super) fn desktop_config_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| Path::new(home).is_absolute())
        .map(|home| PathBuf::from(home).join(".penta/desktop.json"))
}

impl WorkspaceCatalog {
    pub(super) fn load(path: &Path) -> Self {
        match Self::read(path) {
            Ok(catalog) => catalog,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                eprintln!("could not read Penta desktop config: {err}");
                Self::default()
            }
        }
    }

    fn read(path: &Path) -> io::Result<Self> {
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

    pub(super) fn save(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .expect("desktop config has a parent directory");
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

    pub(super) fn select(&mut self, workspace: &DesktopWorkspace, opened_at_ms: i64) {
        self.current.clone_from(&workspace.path);
        self.forget(&workspace.path);
        self.recent.insert(
            0,
            RecentWorkspace {
                path: workspace.path.clone(),
                name: workspace.name.clone(),
                opened_at_ms,
            },
        );
        self.recent.truncate(MAX_RECENT);
    }

    pub(super) fn forget(&mut self, path: &Path) {
        self.recent.retain(|entry| entry.path != path);
    }

    pub(super) fn startup(
        &self,
        default_dir: impl FnOnce() -> PathBuf,
    ) -> Result<DesktopWorkspace, String> {
        if self.current.is_absolute() {
            match DesktopWorkspace::open(&self.current, self) {
                Ok(workspace) => return Ok(workspace),
                Err(err) => eprintln!("could not open current Penta workspace: {err}"),
            }
        }
        let path = default_dir();
        let path = path.canonicalize().unwrap_or(path);
        let layout = WorkspaceLayout::from_root(&path);
        let name = load_manifest(&layout)
            .ok()
            .map_or_else(|| "Default".to_owned(), |manifest| manifest.name);
        DesktopWorkspace::load(path, name)
    }
}

pub(super) struct DesktopWorkspace {
    pub path: PathBuf,
    pub name: String,
    pub store: WorkspaceStore,
    pub blobs: BlobStore,
}

impl DesktopWorkspace {
    pub(super) fn open(path: &Path, catalog: &WorkspaceCatalog) -> Result<Self, String> {
        if !path.is_absolute() {
            return Err("Enter an absolute workspace directory path.".to_owned());
        }
        let path = path
            .canonicalize()
            .map_err(|err| format!("Cannot open '{}': {err}", path.display()))?;
        if !path.is_dir() {
            return Err(format!(
                "'{}' is not a workspace directory.",
                path.display()
            ));
        }
        let layout = WorkspaceLayout::from_root(&path);
        let name = match load_manifest(&layout) {
            Ok(manifest) if manifest.api_version == "penta/v1" => manifest.name,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound && path.join("workspace.db").is_file() =>
            {
                catalog
                    .recent
                    .iter()
                    .find(|entry| entry.path == path)
                    .map_or_else(
                        || {
                            path.file_name()
                                .unwrap_or(path.as_os_str())
                                .to_string_lossy()
                                .into_owned()
                        },
                        |entry| entry.name.clone(),
                    )
            }
            _ => {
                return Err(format!(
                    "'{}' is not a Penta workspace. Choose a workspace folder, or an empty folder to start a new one.",
                    path.display()
                ));
            }
        };
        Self::load(path, name)
    }

    fn load(path: PathBuf, name: String) -> Result<Self, String> {
        let layout = WorkspaceLayout::from_root(&path);
        let legacy_db = path.join("workspace.db");
        let db_file = if legacy_db.exists() || !layout.config_file.exists() {
            legacy_db
        } else {
            layout.db_file
        };
        let store = WorkspaceStore::open(db_file)
            .map_err(|err| format!("Cannot open workspace database: {err}"))?;
        let blobs = BlobStore::open(layout.blobs_dir)
            .map_err(|err| format!("Cannot open workspace blob store: {err}"))?;
        Ok(Self {
            path,
            name,
            store,
            blobs,
        })
    }
}

pub(super) fn require_empty_dir(path: &Path) -> Result<(), String> {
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

pub(super) fn create_workspace_dir(path: &Path, name: &str) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("Enter an absolute workspace directory path.".to_owned());
    }
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err("Enter a workspace name without control characters.".to_owned());
    }
    require_empty_dir(path)?;
    init_workspace(path, name, &[]).map_err(|err| format!("Cannot create workspace: {err}"))?;
    path.canonicalize().map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_catalog_round_trips_with_private_permissions() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join(".penta/desktop.json");
        let dir = create_workspace_dir(&temp.path().join("client"), "Client Review").unwrap();
        let mut catalog = WorkspaceCatalog::default();
        let workspace = DesktopWorkspace::open(&dir, &catalog).unwrap();
        catalog.select(&workspace, 123);
        catalog.save(&config_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                config_path.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let loaded = WorkspaceCatalog::read(&config_path).unwrap();
        assert_eq!(loaded.current, dir);
        assert_eq!(
            loaded.recent,
            vec![RecentWorkspace {
                path: dir,
                name: "Client Review".into(),
                opened_at_ms: 123,
            }]
        );
    }

    #[test]
    fn workspace_catalog_keeps_ten_distinct_recent_workspaces() {
        let temp = tempfile::tempdir().unwrap();
        let mut catalog = WorkspaceCatalog::default();
        for index in 0..11 {
            let name = format!("Project {index}");
            let path = create_workspace_dir(&temp.path().join(&name), &name).unwrap();
            let workspace = DesktopWorkspace::open(&path, &catalog).unwrap();
            catalog.select(&workspace, index);
        }
        let reopened = DesktopWorkspace::open(&temp.path().join("Project 4"), &catalog).unwrap();
        catalog.select(&reopened, 20);
        let names: Vec<_> = catalog
            .recent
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
                "Project 1"
            ]
        );
        assert_eq!(catalog.recent[0].opened_at_ms, 20);
        catalog.forget(&reopened.path);
        assert_eq!(catalog.current, reopened.path);
        assert!(
            catalog
                .recent
                .iter()
                .all(|entry| entry.path != reopened.path)
        );
    }

    #[test]
    fn workspace_catalog_startup_falls_back_for_invalid_or_missing_current() {
        let temp = tempfile::tempdir().unwrap();
        let fallback = temp.path().join("default");
        fs::create_dir(&fallback).unwrap();
        let invalid = temp.path().join("not-a-workspace");
        fs::create_dir(&invalid).unwrap();
        for current in [PathBuf::new(), temp.path().join("missing"), invalid] {
            let catalog = WorkspaceCatalog {
                current,
                ..WorkspaceCatalog::default()
            };
            let workspace = catalog.startup(|| fallback.clone()).unwrap();
            assert_eq!(workspace.path, fallback.canonicalize().unwrap());
            assert_eq!(workspace.name, "Default");
        }
    }

    #[test]
    fn workspace_catalog_creates_and_reopens_a_named_workspace() {
        let temp = tempfile::tempdir().unwrap();
        let path = create_workspace_dir(&temp.path().join("audit"), "Quarterly Audit").unwrap();
        let mut catalog = WorkspaceCatalog::default();
        let workspace = DesktopWorkspace::open(&path, &catalog).unwrap();
        workspace.store.set_kv("test_key", "test_value", 1).unwrap();
        catalog.select(&workspace, 1);
        drop(workspace);
        assert!(create_workspace_dir(&path, "Different name").is_err());
        let workspace = catalog
            .startup(|| panic!("a valid current workspace must be opened"))
            .unwrap();
        assert_eq!(workspace.name, "Quarterly Audit");
        assert_eq!(
            workspace.store.get_kv("test_key").unwrap().as_deref(),
            Some("test_value")
        );
    }
}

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

    pub(super) fn select(&mut self, workspace: &DesktopWorkspace, opened_at_ms: i64) {
        self.current.clone_from(&workspace.folder);
        self.forget(&workspace.folder);
        self.recent.insert(
            0,
            RecentWorkspace {
                path: workspace.folder.clone(),
                name: workspace.name.clone(),
                opened_at_ms,
            },
        );
        self.recent.truncate(MAX_RECENT);
    }

    /// Consume the one-shot flag `open_workspace` sets before restarting into a chosen folder.
    pub(super) fn take_skip_chooser(&mut self) -> bool {
        std::mem::take(&mut self.skip_chooser_once)
    }

    pub(super) fn forget(&mut self, path: &Path) {
        self.recent.retain(|entry| entry.path != path);
    }

    pub(super) fn startup(
        &self,
        default_folder: impl FnOnce() -> PathBuf,
    ) -> Result<DesktopWorkspace, String> {
        if self.current.is_absolute() {
            match DesktopWorkspace::open(&self.current, self) {
                Ok(workspace) => return Ok(workspace),
                Err(err) => eprintln!("could not open current Penta workspace: {err}"),
            }
        }
        DesktopWorkspace::open(&default_folder(), self)
    }
}

/// An opened workspace: `folder` is what the operator chose (the Terminal starts there) and
/// `path` holds Penta's data. A folder that is not itself a workspace keeps its data in
/// `<folder>/.penta/workspace`.
pub(super) struct DesktopWorkspace {
    pub folder: PathBuf,
    pub path: PathBuf,
    pub name: String,
    pub store: WorkspaceStore,
    pub blobs: BlobStore,
}

fn data_dir_for(folder: &Path) -> PathBuf {
    folder.join(".penta").join("workspace")
}

impl DesktopWorkspace {
    pub(super) fn open(folder: &Path, catalog: &WorkspaceCatalog) -> Result<Self, String> {
        if !folder.is_absolute() {
            return Err("Enter an absolute folder path.".to_owned());
        }
        let folder = folder
            .canonicalize()
            .map_err(|err| format!("Cannot open '{}': {err}", folder.display()))?;
        if !folder.is_dir() {
            return Err(format!("'{}' is not a folder.", folder.display()));
        }
        if let Some(name) = workspace_name(&folder, catalog)? {
            // `<folder>/.penta/workspace` chosen directly opens as its folder.
            let owner = folder
                .parent()
                .and_then(Path::parent)
                .filter(|owner| data_dir_for(owner) == folder)
                .map_or_else(|| folder.clone(), Path::to_path_buf);
            return Self::load(owner, folder, name);
        }
        let data = data_dir_for(&folder);
        let name = match workspace_name(&data, catalog)? {
            Some(name) => name,
            None => {
                let name = folder.file_name().map_or_else(
                    || "Workspace".to_owned(),
                    |n| n.to_string_lossy().into_owned(),
                );
                init_workspace(&data, &name, &[]).map_err(|err| {
                    format!(
                        "Cannot create workspace data in '{}': {err}",
                        data.display()
                    )
                })?;
                // Captured traffic holds credentials; keep it out of the folder's git history.
                let ignore = folder.join(".penta").join(".gitignore");
                if !ignore.exists() {
                    fs::write(&ignore, "*\n").map_err(|err| err.to_string())?;
                }
                name
            }
        };
        Self::load(folder, data, name)
    }

    fn load(folder: PathBuf, path: PathBuf, name: String) -> Result<Self, String> {
        let layout = WorkspaceLayout::from_root(&path);
        let legacy_db = path.join("workspace.db");
        let db_file = if legacy_db.exists() || !layout.config_file.exists() {
            legacy_db
        } else {
            layout.db_file
        };
        let store = WorkspaceStore::open(db_file)
            .map_err(|err| format!("Cannot open workspace database: {err}"))?;
        // Rows a crashed session left pending would otherwise spin until the proxy starts; a
        // proxy elsewhere that is still finishing one overrides the mark when it completes.
        let _ = store.interrupt_pending_traffic();
        let blobs = BlobStore::open(layout.blobs_dir)
            .map_err(|err| format!("Cannot open workspace blob store: {err}"))?;
        Ok(Self {
            folder,
            path,
            name,
            store,
            blobs,
        })
    }
}

/// The workspace name when `path` holds Penta data (a `penta/v1` manifest, or a legacy
/// `workspace.db` without one), `None` when it holds none, and an error for a foreign manifest.
fn workspace_name(path: &Path, catalog: &WorkspaceCatalog) -> Result<Option<String>, String> {
    let layout = WorkspaceLayout::from_root(path);
    match load_manifest(&layout) {
        Ok(manifest) if manifest.api_version == "penta/v1" => Ok(Some(manifest.name)),
        Ok(_) => Err(format!(
            "'{}' has an unsupported penta.yaml.",
            path.display()
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if !path.join("workspace.db").is_file() {
                return Ok(None);
            }
            Ok(Some(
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
                    ),
            ))
        }
        Err(err) => Err(format!(
            "Cannot read the workspace manifest in '{}': {err}",
            path.display()
        )),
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
        let file = temp.path().join("a-file");
        fs::write(&file, "x").unwrap();
        for current in [PathBuf::new(), temp.path().join("missing"), file] {
            let catalog = WorkspaceCatalog {
                current,
                ..WorkspaceCatalog::default()
            };
            let workspace = catalog.startup(|| fallback.clone()).unwrap();
            assert_eq!(workspace.folder, fallback.canonicalize().unwrap());
            assert_eq!(workspace.path, workspace.folder.join(".penta/workspace"));
            assert_eq!(workspace.name, "default");
        }
    }

    #[test]
    fn chooser_skip_flag_survives_one_restart_only() {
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
    fn any_folder_opens_with_its_data_in_a_git_ignored_penta_dir() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("shop-app");
        fs::create_dir(&project).unwrap();
        fs::write(project.join("README.md"), "mine").unwrap();
        let catalog = WorkspaceCatalog::default();

        let workspace = DesktopWorkspace::open(&project, &catalog).unwrap();
        let folder = project.canonicalize().unwrap();
        assert_eq!(workspace.folder, folder);
        assert_eq!(workspace.path, folder.join(".penta/workspace"));
        assert_eq!(workspace.name, "shop-app");
        workspace.store.set_kv("kept", "yes", 1).unwrap();
        drop(workspace);
        assert_eq!(
            fs::read_to_string(folder.join(".penta/.gitignore")).unwrap(),
            "*\n"
        );
        let mut top: Vec<_> = fs::read_dir(&folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        top.sort();
        assert_eq!(top, [".penta", "README.md"]);

        // Reopening the folder, or its data dir directly, reaches the same data and folder.
        for path in [folder.clone(), folder.join(".penta/workspace")] {
            let reopened = DesktopWorkspace::open(&path, &catalog).unwrap();
            assert_eq!(reopened.folder, folder);
            assert_eq!(
                reopened.store.get_kv("kept").unwrap().as_deref(),
                Some("yes")
            );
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

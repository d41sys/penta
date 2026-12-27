//! What Policy & GRC asks of the workspace, run off the UI thread: reading and saving the
//! chosen catalogue and its posture (the workspace's key-value table, so everything here is
//! scoped to the open workspace), importing a catalogue, finding which evidence links point at
//! nothing, and listing the objects that can be linked.

use std::path::Path;

use domain::grc::catalogue::{Catalogue, CatalogueKind, CompactFile};
use domain::grc::import::{
    ImportOptions, MAX_IMPORT_BYTES, import_csv_catalogue, import_oscal_catalog, imported_id,
};
use domain::grc::posture::{EvidenceLink, Posture, ScanSession};
use domain::grc::{ComplianceSnapshot, catalogue};
use policy::{WorkspaceRoot, read_picked_file};
use serde::{Deserialize, Serialize};

use crate::App;
use crate::host::{Host, now_ms};

/// Why a catalogue could not be read. The window words it in its own language when it shows it.
pub enum Failure {
    /// The workspace holds no catalogue of this id.
    Missing(String),
    /// The saved catalogue of this id could not be parsed.
    Unreadable { id: String, error: String },
    /// What another part of the program said.
    Other(String),
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

impl Failure {
    pub(super) fn words(self, app: &App) -> String {
        match self {
            Self::Missing(id) => app.format("policy.catalogue_missing", &[("id", &id)]),
            Self::Unreadable { id, error } => {
                app.format("policy.catalogue_unreadable", &[("id", &id), ("e", &error)])
            }
            Self::Other(error) => error,
        }
    }
}

const KEY_ACTIVE: &str = "grc.active";
const KEY_IMPORTED: &str = "grc.imported";

/// This run's scan session. Task ids restart with the process, so a scan link names the run
/// that made it and resolves only in that run.
pub(super) fn session() -> ScanSession {
    static SESSION: std::sync::OnceLock<ScanSession> = std::sync::OnceLock::new();
    // `rand::rng()` is a CSPRNG seeded from the operating system.
    *SESSION.get_or_init(|| ScanSession(rand::random::<u64>().max(1)))
}

/// The link to scan task `task` of this run.
pub(super) fn scan_link(task: u64) -> EvidenceLink {
    EvidenceLink::Scan {
        session: session(),
        task,
    }
}

fn key_catalogue(id: &str) -> String {
    format!("grc.catalogue.{id}")
}
fn key_posture(id: &str) -> String {
    format!("grc.posture.{id}")
}
fn key_snapshot(id: &str) -> String {
    format!("grc.snapshot.{id}")
}

/// A catalogue offered in the framework list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub imported: bool,
}

/// A catalogue and the workspace's answers to it.
pub struct Opened {
    pub catalogue: Catalogue,
    pub posture: Posture,
}

/// What opening the pane reads: the frameworks on offer, and the one the workspace chose.
pub struct Loaded {
    pub entries: Vec<Entry>,
    pub opened: Option<Opened>,
}

/// An object that can be linked as evidence, as the Evidence tab lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub link: EvidenceLink,
    /// What it is called.
    pub label: String,
    /// A few words more: severity and state, method and status.
    pub detail: String,
}

/// Which objects the Evidence tab lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Source {
    #[default]
    Findings,
    Scans,
    History,
    Files,
}

impl Source {
    pub const ALL: [Source; 4] = [Self::Findings, Self::Scans, Self::History, Self::Files];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Findings => "Findings",
            Self::Scans => "Scans",
            Self::History => "History",
            Self::Files => "Files",
        }
    }
}

fn bundled_entries() -> Vec<Entry> {
    catalogue::BUNDLED
        .iter()
        .map(|b| Entry {
            id: b.id.to_string(),
            name: b.name.to_string(),
            imported: false,
        })
        .collect()
}

fn imported_entries(store: &domain::WorkspaceStore) -> Vec<Entry> {
    store
        .get_kv(KEY_IMPORTED)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str::<Vec<Entry>>(&t).ok())
        .unwrap_or_default()
}

fn load_catalogue(store: &domain::WorkspaceStore, id: &str) -> Result<Catalogue, Failure> {
    if let Some(c) = Catalogue::bundled(id) {
        return Ok(c);
    }
    let text = store
        .get_kv(&key_catalogue(id))
        .map_err(|e| e.to_string())?
        .ok_or_else(|| Failure::Missing(id.to_string()))?;
    let file: CompactFile = serde_json::from_str(&text).map_err(|e| Failure::Unreadable {
        id: id.to_string(),
        error: e.to_string(),
    })?;
    Ok(Catalogue::from_compact(file, CatalogueKind::Imported))
}

fn open(store: &domain::WorkspaceStore, id: &str) -> Result<Opened, Failure> {
    let catalogue = load_catalogue(store, id)?;
    let posture = match store.get_kv(&key_posture(id)).map_err(|e| e.to_string())? {
        Some(text) => Posture::from_json(&text)?,
        None => Posture::new(id),
    };
    Ok(Opened { catalogue, posture })
}

impl Host {
    /// The frameworks on offer, and the open one's catalogue and posture.
    pub fn grc_load(&self) -> impl Future<Output = Result<Loaded, Failure>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let mut entries = bundled_entries();
                entries.extend(imported_entries(&store));
                let active = store.get_kv(KEY_ACTIVE).map_err(|e| e.to_string())?;
                let opened = match active.filter(|id| entries.iter().any(|e| &e.id == id)) {
                    Some(id) => Some(open(&store, &id)?),
                    None => None,
                };
                Ok(Loaded { entries, opened })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Makes `id` the workspace's framework and reads it with its posture.
    pub fn grc_open(
        &self,
        id: String,
    ) -> impl Future<Output = Result<Opened, Failure>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let opened = open(&store, &id)?;
                store
                    .set_kv(KEY_ACTIVE, &id, now_ms())
                    .map_err(|e| e.to_string())?;
                Ok(opened)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Stores the posture of `id` (the JSON of [`Posture::to_json`]).
    pub fn grc_save_posture(
        &self,
        id: String,
        json: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .set_kv(&key_posture(&id), &json, now_ms())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Reads the catalogue file the user picked (an absolute path), makes it a framework of this
    /// workspace and opens it. A path ending in `.csv` is read as CSV, anything else as OSCAL
    /// catalog JSON.
    pub fn grc_import(
        &self,
        path: String,
    ) -> impl Future<Output = Result<(Vec<Entry>, Opened), Failure>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let path = Path::new(path.trim());
                let bytes =
                    read_picked_file(path, MAX_IMPORT_BYTES as u64).map_err(|e| e.to_string())?;
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("catalogue");
                let id = imported_id(stem);
                let csv = path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("csv"));
                let cat = if csv {
                    import_csv_catalogue(&bytes, &id, stem, CatalogueKind::Imported)
                } else {
                    import_oscal_catalog(
                        &bytes,
                        &id,
                        CatalogueKind::Imported,
                        ImportOptions::default(),
                    )
                }
                .map_err(|e| e.to_string())?;
                let json = serde_json::to_string(&cat.to_compact()).map_err(|e| e.to_string())?;
                store
                    .set_kv(&key_catalogue(&id), &json, now_ms())
                    .map_err(|e| e.to_string())?;
                let mut imported = imported_entries(&store);
                imported.retain(|e| e.id != id);
                imported.push(Entry {
                    id: id.clone(),
                    name: cat.name.clone(),
                    imported: true,
                });
                store
                    .set_kv(
                        KEY_IMPORTED,
                        &serde_json::to_string(&imported).map_err(|e| e.to_string())?,
                        now_ms(),
                    )
                    .map_err(|e| e.to_string())?;
                store
                    .set_kv(KEY_ACTIVE, &id, now_ms())
                    .map_err(|e| e.to_string())?;
                let opened = open(&store, &id)?;
                let mut entries = bundled_entries();
                entries.extend(imported);
                Ok((entries, opened))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The links among `links` whose object is gone from the workspace. A check that cannot be
    /// made is an error, never "nothing is gone".
    pub fn grc_dangling(
        &self,
        links: Vec<EvidenceLink>,
    ) -> impl Future<Output = Result<Vec<EvidenceLink>, String>> + Send + use<> {
        let store = self.store.clone();
        let scans = std::sync::Arc::clone(&self.scan_tasks);
        let dir = self.workspace_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let mut root: Option<WorkspaceRoot> = None;
                let mut gone = Vec::new();
                for link in links {
                    let is_gone = match &link {
                        EvidenceLink::Finding(id) => {
                            store.get_finding(id).map_err(|e| e.to_string())?.is_none()
                        }
                        EvidenceLink::Traffic(id) => store
                            .get_traffic_by_id(*id)
                            .map_err(|e| e.to_string())?
                            .is_none(),
                        EvidenceLink::Scan { session: s, task } => {
                            !(s.is(session()) && scans.contains(*task))
                        }
                        EvidenceLink::File(path) => {
                            if root.is_none() {
                                root = Some(WorkspaceRoot::open(&dir).map_err(|e| e.to_string())?);
                            }
                            root.as_ref().is_none_or(|r| r.read_head(path, 0).is_err())
                        }
                    };
                    if is_gone {
                        gone.push(link);
                    }
                }
                Ok(gone)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The objects of `source` that can be linked.
    pub fn grc_candidates(
        &self,
        source: Source,
    ) -> impl Future<Output = Result<Vec<Candidate>, String>> + Send + 'static {
        let store = self.store.clone();
        let scans = self.list_scan_tasks();
        async move {
            tokio::task::spawn_blocking(move || match source {
                Source::Findings => store
                    .list_findings()
                    .map_err(|e| e.to_string())
                    .map(|rows| {
                        rows.into_iter()
                            .map(|f| Candidate {
                                label: f.title.clone(),
                                detail: format!("{}, {}", f.severity, f.status),
                                link: EvidenceLink::Finding(f.id),
                            })
                            .collect()
                    }),
                Source::Scans => Ok(scans
                    .into_iter()
                    .map(|s| Candidate {
                        label: format!(
                            "{} ({}, started {})",
                            s.name,
                            s.target,
                            ui::utc_stamp(s.created_at_ms)
                        ),
                        detail: format!(
                            "{}, {}",
                            s.target,
                            format!("{:?}", s.state).to_lowercase()
                        ),
                        link: scan_link(s.id),
                    })
                    .collect()),
                Source::History => {
                    store
                        .list_site_exchanges()
                        .map_err(|e| e.to_string())
                        .map(|rows| {
                            rows.into_iter()
                                .map(|r| Candidate {
                                    label: format!("{} {}{}", r.method, r.host, r.path),
                                    detail: r.status_code.to_string(),
                                    link: EvidenceLink::Traffic(r.id),
                                })
                                .collect()
                        })
                }
                Source::Files => Ok(Vec::new()),
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Whether `path` names a regular file inside the workspace.
    pub fn grc_file_exists(&self, path: String) -> impl Future<Output = bool> + Send + 'static {
        let dir = self.workspace_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                WorkspaceRoot::open(&dir).is_ok_and(|r| r.read_head(&path, 0).is_ok())
            })
            .await
            .unwrap_or(false)
        }
    }

    /// The workspace's saved baseline snapshot for `id`, if one was saved.
    pub fn grc_snapshot(
        &self,
        id: String,
    ) -> impl Future<Output = Option<ComplianceSnapshot>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .get_kv(&key_snapshot(&id))
                    .ok()
                    .flatten()
                    .and_then(|t| serde_json::from_str(&t).ok())
            })
            .await
            .unwrap_or(None)
        }
    }

    pub fn grc_save_snapshot(
        &self,
        id: String,
        snapshot: ComplianceSnapshot,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let json = serde_json::to_string(&snapshot).map_err(|e| e.to_string())?;
                store
                    .set_kv(&key_snapshot(&id), &json, now_ms())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

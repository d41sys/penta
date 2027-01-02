//! Async host operations for the Attack Graph (Dual Graph) pane: loading Asset & Exploration
//! snapshots and hypotheses, scope-gated host enrichment, hypothesis persistence, OpenAPI/GraphQL
//! schema import, deterministic external scan ingestion, and identity files with the paths
//! between what they name.

use std::path::PathBuf;
use std::sync::Arc;

use agent::{ScanFormat, ScanIngestionReport, ingest_scan_output};
use domain::{AssetNode, ExplorationNode, GraphSnapshot, HypothesisRecord};
use proxy::{ApiImportResult, AssetEnrichmentResult, enrich_asset_target, import_api_schema};

use workflow::{
    FileId, IdentityChange, IdentityFile, IdentityFiles, IdentityFormat, KeptFile,
    MAX_IDENTITY_BYTES,
};

use super::Found;
use crate::host::{Host, now_ms};

/// Where an identity file's text is.
pub enum IdentitySource {
    Pasted(String),
    /// Chosen in the system's file panel.
    File(PathBuf),
}

/// Combined graph & hypothesis snapshot loaded from the workspace store.
#[derive(Clone, Debug)]
pub struct DualGraphSnapshot {
    pub asset: GraphSnapshot<AssetNode>,
    pub exploration: GraphSnapshot<ExplorationNode>,
    pub hypotheses: Vec<HypothesisRecord>,
    /// The identity files the workspace keeps, or why they cannot be read: the rest of the
    /// graph does not need them.
    pub identity_files: Result<Vec<KeptFile>, String>,
}

impl Default for DualGraphSnapshot {
    fn default() -> Self {
        Self {
            asset: GraphSnapshot {
                nodes: Vec::new(),
                edges: Vec::new(),
            },
            exploration: GraphSnapshot {
                nodes: Vec::new(),
                edges: Vec::new(),
            },
            hypotheses: Vec::new(),
            identity_files: Ok(Vec::new()),
        }
    }
}

impl Host {
    /// Load Asset Graph snapshot, Exploration Graph snapshot, and Hypotheses.
    pub fn graph_load(
        &self,
    ) -> impl Future<Output = Result<DualGraphSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let asset = store
                    .load_asset_graph()
                    .map_err(|e| format!("load asset graph: {e}"))?
                    .export_snapshot();
                let exploration = store
                    .load_exploration_graph()
                    .map_err(|e| format!("load exploration graph: {e}"))?
                    .export_snapshot();
                let hypotheses = store
                    .list_hypotheses()
                    .map_err(|e| format!("list hypotheses: {e}"))?;
                Ok(DualGraphSnapshot {
                    asset,
                    exploration,
                    hypotheses,
                    identity_files: IdentityFiles::kept(&store),
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Enrich a target host through `penta-proxy::enrich_asset_target` under operator `ScopePolicy`.
    pub fn graph_enrich_host(
        &self,
        target: String,
    ) -> impl Future<Output = Result<AssetEnrichmentResult, String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let traffic = self.traffic();
        async move {
            let policy = scope.lock().await.for_operator();
            let pipeline = traffic.controls().await?;
            enrich_asset_target(&target, &policy, &store, Some(&bus), Some(&pipeline)).await
        }
    }

    /// Persist a validated [`HypothesisRecord`].
    pub fn graph_upsert_hypothesis(
        &self,
        rec: HypothesisRecord,
    ) -> impl Future<Output = Result<HypothesisRecord, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_hypothesis(&rec)
                    .map_err(|e| format!("save hypothesis: {e}"))?;
                Ok(rec)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Deterministically parse and import an OpenAPI/Swagger/GraphQL schema into the Asset Graph.
    pub fn graph_import_api_schema(
        &self,
        raw_spec: String,
        default_base_url: String,
    ) -> impl Future<Output = Result<(ApiImportResult, Vec<String>), String>> + Send + 'static {
        let store = self.store.clone();
        let scope = self.scope.clone();
        async move {
            let policy = scope.lock().await.for_operator();
            tokio::task::spawn_blocking(move || {
                let found = import_api_schema(&raw_spec, &default_base_url, Some(&store))?;
                let outside = proxy::out_of_scope(
                    &policy,
                    found
                        .endpoints
                        .iter()
                        .map(|e| (e.method.as_str(), e.url.as_str(), e.shown.as_str())),
                );
                Ok((found, outside))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Reads an identity file, keeps what it says with the workspace's other ones, and makes
    /// the asset graph say what they say together. `scope` is the cluster a Kubernetes file is
    /// from, or who an IAM policy is attached to.
    pub fn graph_import_identity(
        &self,
        format: IdentityFormat,
        scope: String,
        source: IdentitySource,
    ) -> impl Future<Output = Result<IdentityChange, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let (path, bytes) = match source {
                    IdentitySource::Pasted(text) => (None, text.into_bytes()),
                    IdentitySource::File(path) => {
                        let bytes = policy::read_picked_file(&path, MAX_IDENTITY_BYTES)
                            .map_err(|e| e.to_string())?;
                        (Some(path.display().to_string()), bytes)
                    }
                };
                let file = IdentityFile::read(format, &scope, path.as_deref(), &bytes, now_ms())
                    .map_err(|e| e.to_string())?;
                IdentityFiles::update(&store, now_ms(), |files| files.put(file))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Takes an identity file, and what only it said, out of the workspace.
    pub fn graph_remove_identity(
        &self,
        file: FileId,
    ) -> impl Future<Output = Result<IdentityChange, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                IdentityFiles::update(&store, now_ms(), |files| files.remove(&file))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The shortest way from one identity to another by the rights the identity files give.
    pub fn graph_path(
        &self,
        start: String,
        goal: String,
    ) -> impl Future<Output = Result<Found, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let graph = IdentityFiles::load(&store)?
                    .graph()
                    .map_err(|e| e.to_string())?;
                Ok(Found {
                    hops: graph.path(&start, &goal),
                    missing: graph.missing,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Deterministically ingest external scanner output into Asset Graph, Findings, and Coverage.
    pub fn graph_ingest_scan(
        &self,
        format: ScanFormat,
        raw_content: String,
    ) -> impl Future<Output = Result<ScanIngestionReport, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || ingest_scan_output(format, &raw_content, &store))
                .await
                .map_err(|e| e.to_string())?
        }
    }
}

//! Async host operations for the Attack Graph (Dual Graph) pane: loading Asset & Exploration
//! snapshots and hypotheses, scope-gated host enrichment, hypothesis persistence, OpenAPI/GraphQL
//! schema import, deterministic external scan ingestion, and identity files with the paths
//! between what they name.

use std::path::PathBuf;
use std::sync::Arc;

use agent::{ScanFormat, ScanIngestionReport, ingest_scan_output};
use domain::{AssetNode, ExplorationNode, GraphSnapshot, HypothesisRecord};
use proxy::{ApiImportResult, AssetEnrichmentResult, enrich_asset_target, import_api_schema};

use workflow::{IdentityFormat, MAX_IDENTITY_BYTES, PathHop, identity_path, read_identity_file};

use crate::host::{Host, now_ms};

/// Where an identity file's text is.
pub enum IdentitySource {
    Pasted(String),
    /// Chosen in the system's file panel.
    File(PathBuf),
}

/// What an identity file added to the graph.
pub struct IdentityImport {
    pub nodes: usize,
    pub edges: usize,
    /// Roles its bindings name that it does not hold.
    pub missing_roles: usize,
}

/// Combined graph & hypothesis snapshot loaded from the workspace store.
#[derive(Clone, Debug)]
pub struct DualGraphSnapshot {
    pub asset: GraphSnapshot<AssetNode>,
    pub exploration: GraphSnapshot<ExplorationNode>,
    pub hypotheses: Vec<HypothesisRecord>,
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

    /// Reads an identity file and merges what it names into the asset graph. `principal` is
    /// who an IAM policy is attached to.
    pub fn graph_import_identity(
        &self,
        format: IdentityFormat,
        principal: String,
        source: IdentitySource,
    ) -> impl Future<Output = Result<IdentityImport, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let bytes = match source {
                    IdentitySource::Pasted(text) => text.into_bytes(),
                    IdentitySource::File(path) => {
                        policy::read_picked_file(&path, MAX_IDENTITY_BYTES)
                            .map_err(|e| e.to_string())?
                    }
                };
                let file =
                    read_identity_file(format, &principal, &bytes).map_err(|e| e.to_string())?;
                let (nodes, edges) = store
                    .merge_asset_graph(&file.graph, now_ms())
                    .map_err(|e| format!("save the graph: {e}"))?;
                Ok(IdentityImport {
                    nodes,
                    edges,
                    missing_roles: file.missing_roles,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The shortest path from one asset to another along the graph's connections.
    pub fn graph_path(
        &self,
        start: String,
        goal: String,
    ) -> impl Future<Output = Result<Option<Vec<PathHop>>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let graph = store
                    .load_asset_graph()
                    .map_err(|e| format!("load asset graph: {e}"))?;
                Ok(identity_path(&graph, &start, &goal))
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

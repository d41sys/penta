//! Dual-Graph engine powered by `petgraph`: Asset Graph ("what exists") and
//! Exploration Graph ("what was tried and why"), with JSON export for `@xyflow/react`.

use std::collections::HashMap;

use petgraph::algo::astar;
use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};

/// Category of a discovered target entity in the Unified Cross-Plane Asset Graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Host,
    Origin,
    Endpoint,
    Parameter,
    Technology,
    Credential,
    Repository,
    PackageDependency,
    CiPipeline,
    IdentityPrincipal,
    CloudResource,
    ClusterWorkload,
    DatabaseInstance,
    BinaryArtifact,
    MobileApp,
    Certificate,
    AiEndpoint,
    McpServer,
    SmartContract,
    HardwareDevice,
    ExposedSecret,
    DetectionRule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetNode {
    pub id: String,
    pub kind: AssetKind,
    pub label: String,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdgeView {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphSnapshot<N> {
    pub nodes: Vec<N>,
    pub edges: Vec<GraphEdgeView>,
}

/// Directed Asset Graph with automatic deduplication by `id` and shortest attack-path lookup.
#[derive(Debug, Default, Clone)]
pub struct AssetGraph {
    graph: DiGraph<AssetNode, String>,
    index: HashMap<String, NodeIndex>,
}

impl AssetGraph {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Upsert an asset node by its canonical ID; returns true if newly inserted.
    pub fn upsert_node(&mut self, node: AssetNode) -> bool {
        if let Some(&idx) = self.index.get(&node.id) {
            if let Some(existing) = self.graph.node_weight_mut(idx) {
                *existing = node;
            }
            return false;
        }
        let id = node.id.clone();
        let idx = self.graph.add_node(node);
        self.index.insert(id, idx);
        true
    }

    /// Add a directed relationship between two existing assets (deduplicated by source/target/relation).
    pub fn connect(&mut self, from_id: &str, to_id: &str, relation: impl Into<String>) -> bool {
        let (Some(&from), Some(&to)) = (self.index.get(from_id), self.index.get(to_id)) else {
            return false;
        };
        let relation = relation.into();
        let exists = self
            .graph
            .edges_connecting(from, to)
            .any(|e| e.weight() == &relation);
        if exists {
            return false;
        }
        self.graph.add_edge(from, to, relation);
        true
    }

    /// Compute the shortest directed path between two asset IDs (e.g., entry origin → privileged endpoint).
    #[must_use]
    pub fn shortest_path(&self, from_id: &str, to_id: &str) -> Option<Vec<String>> {
        let (&start, &goal) = (self.index.get(from_id)?, self.index.get(to_id)?);
        let (_, path) = astar(&self.graph, start, |n| n == goal, |_| 1_u32, |_| 0_u32)?;
        Some(
            path.into_iter()
                .filter_map(|idx| self.graph.node_weight(idx).map(|n| n.id.clone()))
                .collect(),
        )
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.graph.node_count()
    }

    #[must_use]
    pub fn export_snapshot(&self) -> GraphSnapshot<AssetNode> {
        let nodes = self.graph.node_weights().cloned().collect();
        let mut edges = Vec::new();
        for edge_idx in self.graph.edge_indices() {
            if let Some((src, dst)) = self.graph.edge_endpoints(edge_idx)
                && let (Some(s), Some(d), Some(rel)) = (
                    self.graph.node_weight(src),
                    self.graph.node_weight(dst),
                    self.graph.edge_weight(edge_idx),
                )
            {
                edges.push(GraphEdgeView {
                    id: format!("{}->{}:{}", s.id, d.id, rel),
                    source: s.id.clone(),
                    target: d.id.clone(),
                    relation: rel.clone(),
                });
            }
        }
        GraphSnapshot { nodes, edges }
    }
}

/// Exploration node kind ("what was tried, with what result, and why").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationKind {
    Goal,
    Intent,
    Action,
    Outcome,
    Finding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationStatus {
    Pending,
    Running,
    Completed,
    Blocked,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplorationNode {
    pub id: String,
    pub kind: ExplorationKind,
    pub title: String,
    pub status: ExplorationStatus,
    pub asset_anchor: Option<String>,
}

/// Directed Exploration Graph anchored back to Asset Graph IDs.
#[derive(Debug, Default, Clone)]
pub struct ExplorationGraph {
    graph: DiGraph<ExplorationNode, String>,
    index: HashMap<String, NodeIndex>,
}

impl ExplorationGraph {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_node(&mut self, node: ExplorationNode) -> bool {
        if let Some(&idx) = self.index.get(&node.id) {
            if let Some(existing) = self.graph.node_weight_mut(idx) {
                *existing = node;
            }
            return false;
        }
        let id = node.id.clone();
        let idx = self.graph.add_node(node);
        self.index.insert(id, idx);
        true
    }

    pub fn connect(&mut self, from_id: &str, to_id: &str, relation: impl Into<String>) -> bool {
        let (Some(&from), Some(&to)) = (self.index.get(from_id), self.index.get(to_id)) else {
            return false;
        };
        let relation = relation.into();
        if self
            .graph
            .edges_connecting(from, to)
            .any(|e| e.weight() == &relation)
        {
            return false;
        }
        self.graph.add_edge(from, to, relation);
        true
    }

    /// Count open (Pending or Running) goals/intents to detect quiet/stagnation states.
    #[must_use]
    pub fn open_work_count(&self) -> usize {
        self.graph
            .node_weights()
            .filter(|n| {
                matches!(
                    n.status,
                    ExplorationStatus::Pending | ExplorationStatus::Running
                )
            })
            .count()
    }

    #[must_use]
    pub fn export_snapshot(&self) -> GraphSnapshot<ExplorationNode> {
        let nodes = self.graph.node_weights().cloned().collect();
        let mut edges = Vec::new();
        for edge_idx in self.graph.edge_indices() {
            if let Some((src, dst)) = self.graph.edge_endpoints(edge_idx)
                && let (Some(s), Some(d), Some(rel)) = (
                    self.graph.node_weight(src),
                    self.graph.node_weight(dst),
                    self.graph.edge_weight(edge_idx),
                )
            {
                edges.push(GraphEdgeView {
                    id: format!("{}->{}:{}", s.id, d.id, rel),
                    source: s.id.clone(),
                    target: d.id.clone(),
                    relation: rel.clone(),
                });
            }
        }
        GraphSnapshot { nodes, edges }
    }
}

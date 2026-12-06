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

/// Length-prefixed canonical edge ID that is injective even when node IDs or relations
/// contain `:` or `->`.
fn canonical_edge_id(source: &str, target: &str, relation: &str) -> String {
    format!(
        "{}:{}->{}:{}:{}",
        source.len(),
        source,
        target.len(),
        target,
        relation
    )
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
                    id: canonical_edge_id(&s.id, &d.id, rel),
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

    /// Count open (`Pending` or `Running`) `Goal` and `Intent` nodes to detect
    /// quiet/stagnation states.
    #[must_use]
    pub fn open_work_count(&self) -> usize {
        self.graph
            .node_weights()
            .filter(|n| {
                matches!(n.kind, ExplorationKind::Goal | ExplorationKind::Intent)
                    && matches!(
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
                    id: canonical_edge_id(&s.id, &d.id, rel),
                    source: s.id.clone(),
                    target: d.id.clone(),
                    relation: rel.clone(),
                });
            }
        }
        GraphSnapshot { nodes, edges }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashSet;

    #[test]
    fn asset_graph_deduplicates_nodes_edges_computes_shortest_path_and_unique_edge_ids() {
        let mut g = AssetGraph::new();
        assert!(g.upsert_node(AssetNode {
            id: "a".to_string(),
            kind: AssetKind::Origin,
            label: "origin".to_string(),
            metadata: json!({}),
        }));
        // Upsert updates existing node in place
        assert!(!g.upsert_node(AssetNode {
            id: "a".to_string(),
            kind: AssetKind::Origin,
            label: "origin-v2".to_string(),
            metadata: json!({"updated": true}),
        }));
        assert_eq!(g.node_count(), 1);

        // Two distinct edges whose naive `source->target:rel` strings would collide:
        // ("a", "b:c", "d") vs ("a", "b", "c:d")
        assert!(g.upsert_node(AssetNode {
            id: "b:c".to_string(),
            kind: AssetKind::Endpoint,
            label: "ep1".to_string(),
            metadata: json!({}),
        }));
        assert!(g.upsert_node(AssetNode {
            id: "b".to_string(),
            kind: AssetKind::Endpoint,
            label: "ep2".to_string(),
            metadata: json!({}),
        }));
        assert!(g.upsert_node(AssetNode {
            id: "target".to_string(),
            kind: AssetKind::DatabaseInstance,
            label: "db".to_string(),
            metadata: json!({}),
        }));

        assert!(g.connect("a", "b:c", "d"));
        assert!(!g.connect("a", "b:c", "d")); // duplicate rejected
        assert!(g.connect("a", "b", "c:d"));
        assert!(g.connect("b", "target", "queries"));
        assert!(!g.connect("missing", "target", "nope"));

        assert_eq!(
            g.shortest_path("a", "target"),
            Some(vec!["a".to_string(), "b".to_string(), "target".to_string()])
        );
        assert_eq!(g.shortest_path("target", "a"), None);

        let snap = g.export_snapshot();
        assert_eq!(snap.nodes.len(), 4);
        assert_eq!(snap.edges.len(), 3);
        let unique_ids: HashSet<&str> = snap.edges.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            unique_ids.len(),
            snap.edges.len(),
            "edge IDs must be unambiguous even with ':' in node IDs or relations"
        );
    }

    #[test]
    fn exploration_graph_counts_only_open_goals_and_intents() {
        let mut g = ExplorationGraph::new();
        assert!(g.upsert_node(ExplorationNode {
            id: "goal-1".to_string(),
            kind: ExplorationKind::Goal,
            title: "Map authz".to_string(),
            status: ExplorationStatus::Pending,
            asset_anchor: Some("origin:1".to_string()),
        }));
        assert!(g.upsert_node(ExplorationNode {
            id: "intent-1".to_string(),
            kind: ExplorationKind::Intent,
            title: "Probe IDOR".to_string(),
            status: ExplorationStatus::Running,
            asset_anchor: Some("endpoint:/invoices".to_string()),
        }));
        assert!(g.upsert_node(ExplorationNode {
            id: "goal-done".to_string(),
            kind: ExplorationKind::Goal,
            title: "Done goal".to_string(),
            status: ExplorationStatus::Completed,
            asset_anchor: None,
        }));
        // Non-Goal/Intent nodes in Pending/Running must NOT inflate open_work_count
        assert!(g.upsert_node(ExplorationNode {
            id: "action-1".to_string(),
            kind: ExplorationKind::Action,
            title: "curl".to_string(),
            status: ExplorationStatus::Running,
            asset_anchor: None,
        }));
        assert!(g.upsert_node(ExplorationNode {
            id: "finding-1".to_string(),
            kind: ExplorationKind::Finding,
            title: "Candidate IDOR".to_string(),
            status: ExplorationStatus::Pending,
            asset_anchor: None,
        }));

        assert_eq!(g.open_work_count(), 2);

        // Transitioning intent-1 to Blocked drops open_work_count to 1
        assert!(!g.upsert_node(ExplorationNode {
            id: "intent-1".to_string(),
            kind: ExplorationKind::Intent,
            title: "Probe IDOR".to_string(),
            status: ExplorationStatus::Blocked,
            asset_anchor: Some("endpoint:/invoices".to_string()),
        }));
        assert_eq!(g.open_work_count(), 1);

        assert!(g.connect("goal-1", "intent-1", "spawns"));
        assert!(!g.connect("goal-1", "intent-1", "spawns"));
        let snap = g.export_snapshot();
        assert_eq!(snap.edges.len(), 1);
        assert_eq!(snap.edges[0].source, "goal-1");
        assert_eq!(snap.edges[0].target, "intent-1");
    }
}

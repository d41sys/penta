//! Declarative `workflow.yaml` (`apiVersion: penta/workflow/v1`) schema and `petgraph` DAG validator.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use penta_policy::ActionRisk;
use petgraph::algo::{is_cyclic_directed, toposort};
use petgraph::graph::DiGraph;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WorkflowSpecError {
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("unsupported apiVersion '{0}' (expected 'penta/workflow/v1')")]
    UnsupportedApiVersion(String),
    #[error("workflow id '{0}' is invalid")]
    InvalidId(String),
    #[error("workflow '{0}' has no nodes")]
    EmptyNodes(String),
    #[error("duplicate node id '{0}'")]
    DuplicateNode(String),
    #[error("node '{from}' references unknown downstream node '{to}'")]
    UnknownEdgeTarget { from: String, to: String },
    #[error("workflow DAG contains a cycle — workflows must be acyclic")]
    CycleDetected,
}

/// The 6 consolidated Penta Domain Suites replacing the flat 22-package inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuiteId {
    AppWeb,
    AppsecSupplyChain,
    InfraAdCloud,
    ClientBinary,
    FrontierSpecialists,
    DfirPurple,
}

impl SuiteId {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppWeb => "app-web",
            Self::AppsecSupplyChain => "appsec-supply-chain",
            Self::InfraAdCloud => "infra-ad-cloud",
            Self::ClientBinary => "client-binary",
            Self::FrontierSpecialists => "frontier-specialists",
            Self::DfirPurple => "dfir-purple",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::AppWeb => "App & Web Suite (Recon · Web · API · Identity)",
            Self::AppsecSupplyChain => {
                "AppSec & Supply Chain Suite (SAST · Secrets · SBOM · CI/CD)"
            }
            Self::InfraAdCloud => "Infra, AD & Cloud Suite (Network · AD/ADCS · Cloud · K8s)",
            Self::ClientBinary => "Client & Binary Suite (Mobile · Desktop · Reverse · Crypto/PQC)",
            Self::FrontierSpecialists => {
                "Frontier Specialist Suite (AI/MCP · Web3 · Hardware · OT-ICS)"
            }
            Self::DfirPurple => "DFIR & Purple Team Suite (Forensics · eBPF · ATT&CK↔D3FEND)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowMode {
    Deterministic,
    Hybrid,
    Autonomous,
    PassiveOnly,
    AssumeBreach,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowSafety {
    #[serde(default = "default_noise_profile")]
    pub noise_profile: String,
    #[serde(default = "default_max_risk")]
    pub max_risk: ActionRisk,
    /// Hard NIST SP 800-82 Rev. 3 passive-only lock (true by default for OT/ICS).
    #[serde(default)]
    pub passive_only_lock: bool,
    #[serde(default = "default_token_budget")]
    pub token_budget: u64,
    #[serde(default = "default_timeout_sec")]
    pub wall_clock_timeout_sec: u64,
}

impl Default for WorkflowSafety {
    fn default() -> Self {
        Self {
            noise_profile: default_noise_profile(),
            max_risk: default_max_risk(),
            passive_only_lock: false,
            token_budget: default_token_budget(),
            wall_clock_timeout_sec: default_timeout_sec(),
        }
    }
}

fn default_noise_profile() -> String {
    "balanced".to_string()
}
const fn default_max_risk() -> ActionRisk {
    ActionRisk::Active
}
const fn default_token_budget() -> u64 {
    60_000
}
const fn default_timeout_sec() -> u64 {
    1800
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowNodeKind {
    /// Stage 0: Verify ScopePolicy, passive_only_lock, and Vault Access Bundles.
    PolicyLock,
    /// Stage 1–2: Deterministic Tier-0 HTTP/TLS/surface probe.
    Tier0Probe,
    /// Stage 1–2: White-box local repo / OpenAPI / route + secret correlation into AssetGraph.
    WhiteBoxCorrelate,
    /// Stage 1–2: Continuous delta recon diffing against previous snapshot.
    BaselineDiff,
    /// Stage 2/6: Multi-surface 3-stage secret & PII scan (`penta-protect`).
    ProtectScan,
    /// Stage 3–4: Bounded AI Planner / Worker intent using progressive-disclosure `SKILL.md`.
    AgentIntent,
    /// Stage 4: Explicit Human-in-the-Loop approval gate before high-risk steps.
    ApprovalGate,
    /// Stage 5: Mandatory deterministic PoC Verification Oracle ("No Exploit, No Report").
    VerifyPoc,
    /// Stage 6–7: Redacted report export + living findings library enrichment.
    ExportReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowNodeSpec {
    pub id: String,
    pub kind: WorkflowNodeKind,
    #[serde(default)]
    pub title: String,
    #[serde(default = "default_node_risk")]
    pub risk: ActionRisk,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub next: Vec<String>,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

const fn default_node_risk() -> ActionRisk {
    ActionRisk::Passive
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowSpec {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub id: String,
    pub name: String,
    pub suite: SuiteId,
    pub mode: WorkflowMode,
    #[serde(default)]
    pub standards: Vec<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub safety: WorkflowSafety,
    #[serde(default = "default_cleanup_hook")]
    pub cleanup_hook: String,
    pub nodes: Vec<WorkflowNodeSpec>,
}

fn default_cleanup_hook() -> String {
    "revoke_leases_and_prune_temp".to_string()
}

impl WorkflowSpec {
    /// Parse a YAML workflow manifest and validate its DAG invariants.
    pub fn from_yaml(yaml: &str) -> Result<Self, WorkflowSpecError> {
        let spec: Self = serde_yaml_ng::from_str(yaml)?;
        spec.validate()?;
        Ok(spec)
    }

    /// Validate schema version, node uniqueness, edge targets, and acyclicity,
    /// returning nodes in deterministic topological execution order.
    pub fn validate(&self) -> Result<Vec<String>, WorkflowSpecError> {
        if self.api_version != "penta/workflow/v1" {
            return Err(WorkflowSpecError::UnsupportedApiVersion(
                self.api_version.clone(),
            ));
        }
        if self.id.trim().is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(WorkflowSpecError::InvalidId(self.id.clone()));
        }
        if self.nodes.is_empty() {
            return Err(WorkflowSpecError::EmptyNodes(self.id.clone()));
        }

        let mut seen = BTreeSet::new();
        let mut graph = DiGraph::<String, ()>::new();
        let mut idx_map = BTreeMap::new();
        for node in &self.nodes {
            if !seen.insert(node.id.clone()) {
                return Err(WorkflowSpecError::DuplicateNode(node.id.clone()));
            }
            let idx = graph.add_node(node.id.clone());
            idx_map.insert(node.id.clone(), idx);
        }

        for node in &self.nodes {
            let Some(&from_idx) = idx_map.get(&node.id) else {
                continue;
            };
            for target in &node.next {
                let Some(&to_idx) = idx_map.get(target) else {
                    return Err(WorkflowSpecError::UnknownEdgeTarget {
                        from: node.id.clone(),
                        to: target.clone(),
                    });
                };
                graph.add_edge(from_idx, to_idx, ());
            }
        }

        if is_cyclic_directed(&graph) {
            return Err(WorkflowSpecError::CycleDetected);
        }
        let sorted = toposort(&graph, None).map_err(|_| WorkflowSpecError::CycleDetected)?;
        Ok(sorted
            .into_iter()
            .filter_map(|idx| graph.node_weight(idx).cloned())
            .collect())
    }

    /// Return all transitive downstream node IDs reachable from `node_id` (excluding `node_id`).
    #[must_use]
    pub fn downstream_dependents(&self, node_id: &str) -> BTreeSet<String> {
        let adj: BTreeMap<&str, &[String]> = self
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), n.next.as_slice()))
            .collect();
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(children) = adj.get(node_id) {
            for child in *children {
                if child != node_id && visited.insert(child.clone()) {
                    queue.push_back(child.as_str());
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(children) = adj.get(curr) {
                for child in *children {
                    if child != node_id && visited.insert(child.clone()) {
                        queue.push_back(child.as_str());
                    }
                }
            }
        }
        visited
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dag_toposort_and_rejects_cycles() -> Result<(), Box<dyn std::error::Error>> {
        let valid_yaml = r#"
apiVersion: penta/workflow/v1
id: sample-dag
name: Sample DAG
suite: app-web
mode: hybrid
nodes:
  - id: lock
    kind: policy_lock
    next: [probe]
  - id: probe
    kind: tier0_probe
    next: [export]
  - id: export
    kind: export_report
"#;
        let spec = WorkflowSpec::from_yaml(valid_yaml)?;
        let order = spec.validate()?;
        assert_eq!(order, vec!["lock", "probe", "export"]);

        let cyclic_yaml = r#"
apiVersion: penta/workflow/v1
id: bad-cycle
name: Cycle
suite: app-web
mode: deterministic
nodes:
  - id: a
    kind: policy_lock
    next: [b]
  - id: b
    kind: tier0_probe
    next: [a]
"#;
        assert!(matches!(
            WorkflowSpec::from_yaml(cyclic_yaml),
            Err(WorkflowSpecError::CycleDetected)
        ));
        Ok(())
    }

    #[test]
    fn rejects_self_loop_and_orders_diamond_dag_with_downstream_dependents()
    -> Result<(), Box<dyn std::error::Error>> {
        let self_loop_yaml = r#"
apiVersion: penta/workflow/v1
id: self-loop
name: Self Loop
suite: app-web
mode: deterministic
nodes:
  - id: a
    kind: policy_lock
    next: [a]
"#;
        assert!(matches!(
            WorkflowSpec::from_yaml(self_loop_yaml),
            Err(WorkflowSpecError::CycleDetected)
        ));

        let diamond_yaml = r#"
apiVersion: penta/workflow/v1
id: diamond-dag
name: Diamond DAG
suite: app-web
mode: hybrid
nodes:
  - id: root
    kind: policy_lock
    next: [left, right]
  - id: left
    kind: white_box_correlate
    next: [join]
  - id: right
    kind: protect_scan
    next: [join]
  - id: join
    kind: export_report
"#;
        let spec = WorkflowSpec::from_yaml(diamond_yaml)?;
        let order = spec.validate()?;
        assert_eq!(order.len(), 4);
        assert_eq!(order[0], "root");
        assert_eq!(order[3], "join");
        let pos = |id: &str| order.iter().position(|x| x == id);
        assert!(pos("root") < pos("left"));
        assert!(pos("root") < pos("right"));
        assert!(pos("left") < pos("join"));
        assert!(pos("right") < pos("join"));

        assert_eq!(
            spec.downstream_dependents("root"),
            BTreeSet::from(["join".to_string(), "left".to_string(), "right".to_string()])
        );
        assert_eq!(
            spec.downstream_dependents("left"),
            BTreeSet::from(["join".to_string()])
        );
        assert!(spec.downstream_dependents("join").is_empty());
        Ok(())
    }
}

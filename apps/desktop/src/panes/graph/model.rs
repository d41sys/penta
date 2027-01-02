//! Pure domain model for the Attack Graph (Dual Graph) pane: tabs, ingest formats, the
//! deterministic layered layout the canvas draws, DSL asset filtering, hypothesis validation,
//! and HTTP endpoint extraction for Repeater handoff.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::host::now_ms;
use agent::ScanFormat;
use domain::{
    AssetKind, AssetNode, ExplorationKind, ExplorationNode, ExplorationStatus, GraphEdgeView,
    GraphSnapshot, HypothesisRecord, SearchableAsset, filter_assets_dsl,
};
use ui::color::Hue;
use workflow::IdentityFormat;

/// Sub-tabs of the Attack Graph pane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GraphTab {
    #[default]
    AssetGraph,
    ExplorationGraph,
    Hypotheses,
    Ingest,
}

impl GraphTab {
    pub const ALL: [GraphTab; 4] = [
        GraphTab::AssetGraph,
        GraphTab::ExplorationGraph,
        GraphTab::Hypotheses,
        GraphTab::Ingest,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            GraphTab::AssetGraph => "graph.tab.asset",
            GraphTab::ExplorationGraph => "graph.tab.exploration",
            GraphTab::Hypotheses => "graph.tab.hypotheses",
            GraphTab::Ingest => "ui.import",
        }
    }
}

/// Supported ingestion formats (API schemas + external scanner outputs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IngestKind {
    #[default]
    ApiSchema,
    NmapXml,
    NucleiJsonl,
    HttpxJson,
    FfufJson,
    Sarif,
    TrivyJson,
    CapaJson,
    FlossJson,
    Kubernetes,
    AwsIam,
    BloodHound,
}

impl IngestKind {
    pub const ALL: [IngestKind; 12] = [
        IngestKind::ApiSchema,
        IngestKind::NmapXml,
        IngestKind::NucleiJsonl,
        IngestKind::HttpxJson,
        IngestKind::FfufJson,
        IngestKind::Sarif,
        IngestKind::TrivyJson,
        IngestKind::CapaJson,
        IngestKind::FlossJson,
        IngestKind::Kubernetes,
        IngestKind::AwsIam,
        IngestKind::BloodHound,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            IngestKind::ApiSchema => "API definition",
            IngestKind::NmapXml => "Nmap XML (-oX)",
            IngestKind::NucleiJsonl => "Nuclei JSONL (-jsonl)",
            IngestKind::HttpxJson => "httpx JSON (-json)",
            IngestKind::FfufJson => "ffuf JSON (-of json)",
            IngestKind::Sarif => "SARIF 2.1.0",
            IngestKind::TrivyJson => "Trivy JSON (-f json)",
            IngestKind::CapaJson => "capa JSON (-j)",
            IngestKind::FlossJson => "FLOSS JSON (-j)",
            IngestKind::Kubernetes => "Kubernetes RBAC (YAML, JSON)",
            IngestKind::AwsIam => "AWS IAM policy (JSON)",
            IngestKind::BloodHound => "BloodHound JSON",
        }
    }

    /// The identity file it is, when it is one.
    pub const fn identity_format(self) -> Option<IdentityFormat> {
        match self {
            IngestKind::Kubernetes => Some(IdentityFormat::Kubernetes),
            IngestKind::AwsIam => Some(IdentityFormat::AwsIam),
            IngestKind::BloodHound => Some(IdentityFormat::BloodHound),
            _ => None,
        }
    }

    pub const fn scan_format(self) -> Option<ScanFormat> {
        match self {
            IngestKind::ApiSchema
            | IngestKind::Kubernetes
            | IngestKind::AwsIam
            | IngestKind::BloodHound => None,
            IngestKind::NmapXml => Some(ScanFormat::NmapXml),
            IngestKind::NucleiJsonl => Some(ScanFormat::NucleiJsonl),
            IngestKind::HttpxJson => Some(ScanFormat::HttpxJson),
            IngestKind::FfufJson => Some(ScanFormat::FfufJson),
            IngestKind::Sarif => Some(ScanFormat::Sarif),
            IngestKind::TrivyJson => Some(ScanFormat::TrivyJson),
            IngestKind::CapaJson => Some(ScanFormat::CapaJson),
            IngestKind::FlossJson => Some(ScanFormat::FlossJson),
        }
    }

    pub const fn sample_payload(self) -> &'static str {
        match self {
            IngestKind::ApiSchema => {
                "{\n  \"openapi\": \"3.0.0\",\n  \"servers\": [{ \"url\": \"http://127.0.0.1:3000\" }],\n  \"paths\": {\n    \"/api/invoices/{id}\": {\n      \"get\": { \"summary\": \"Fetch invoice\" }\n    }\n  }\n}"
            }
            IngestKind::NmapXml => {
                "<nmaprun><host><address addr=\"127.0.0.1\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"3000\"><state state=\"open\"/><service name=\"http\"/></port></ports></host></nmaprun>"
            }
            IngestKind::NucleiJsonl => {
                "{\"template-id\":\"exposed-panel\",\"info\":{\"name\":\"Exposed Admin Panel\",\"severity\":\"medium\"},\"matched-at\":\"http://127.0.0.1:3000/admin\"}"
            }
            IngestKind::HttpxJson => {
                "{\"url\":\"http://127.0.0.1:3000\",\"status_code\":200,\"title\":\"Practice Lab\",\"webserver\":\"hyper\"}"
            }
            IngestKind::FfufJson => {
                "{\"results\":[{\"url\":\"http://127.0.0.1:3000/admin\",\"status\":200,\"length\":512}]}"
            }
            IngestKind::Sarif => {
                "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"semgrep\"}},\"results\":[{\"ruleId\":\"sql-injection\",\"level\":\"error\",\"message\":{\"text\":\"Unsanitized query\"},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"src/db.rs\"}}}]}]}]}"
            }
            IngestKind::TrivyJson => {
                "{\"Results\":[{\"Target\":\"Cargo.lock\",\"Vulnerabilities\":[{\"VulnerabilityID\":\"CVE-2025-0001\",\"PkgName\":\"demo\",\"Severity\":\"HIGH\",\"Title\":\"Demo advisory\"}]}]}"
            }
            IngestKind::CapaJson => "{\"rules\":{}}",
            IngestKind::FlossJson => "{\"strings\":{\"static_strings\":[]}}",
            IngestKind::Kubernetes => {
                "kind: ServiceAccount\nmetadata:\n  name: payments\n  namespace: shop\n  annotations:\n    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/payments\n---\nkind: Role\nmetadata:\n  name: secret-reader\n  namespace: shop\nrules:\n  - apiGroups: [\"\"]\n    resources: [\"secrets\"]\n    verbs: [\"get\", \"list\"]\n---\nkind: RoleBinding\nmetadata:\n  name: payments-reads-secrets\n  namespace: shop\nsubjects:\n  - kind: ServiceAccount\n    name: payments\nroleRef:\n  kind: Role\n  name: secret-reader\n"
            }
            IngestKind::AwsIam => {
                "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [\n    {\n      \"Effect\": \"Allow\",\n      \"Action\": \"sts:AssumeRole\",\n      \"Resource\": \"arn:aws:iam::123456789012:role/admin\"\n    }\n  ]\n}"
            }
            IngestKind::BloodHound => {
                "{\n  \"meta\": { \"type\": \"groups\", \"version\": 5 },\n  \"data\": [\n    {\n      \"ObjectIdentifier\": \"S-1-5-21-1-2-3-512\",\n      \"Properties\": { \"name\": \"DOMAIN ADMINS@LAB.LOCAL\" },\n      \"Members\": [{ \"ObjectIdentifier\": \"S-1-5-21-1-2-3-1105\", \"ObjectType\": \"User\" }]\n    }\n  ]\n}"
            }
        }
    }
}

/// What a sample says it is from: the cluster, or who the policy is attached to.
pub const SAMPLE_CLUSTER: &str = "prod-eu";
pub const SAMPLE_PRINCIPAL: &str = "arn:aws:iam::123456789012:role/payments";

/// The mark a node of a group carries before its label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Square,
    Circle,
    Diamond,
}

/// A legend entry: the nodes of a kind (or of a family of kinds) and how they are marked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    /// The catalog key of the group's name.
    pub key: &'static str,
    /// `None`: the neutral ink.
    pub hue: Option<Hue>,
    pub shape: Shape,
}

/// The asset families the canvas tells apart, in legend order.
pub const ASSET_GROUPS: [Group; 7] = [
    Group {
        key: "graph.group.host",
        hue: Some(Hue::Blue),
        shape: Shape::Square,
    },
    Group {
        key: "graph.group.endpoint",
        hue: Some(Hue::Purple),
        shape: Shape::Circle,
    },
    Group {
        key: "graph.group.parameter",
        hue: Some(Hue::Yellow),
        shape: Shape::Diamond,
    },
    Group {
        key: "graph.group.technology",
        hue: Some(Hue::Green),
        shape: Shape::Square,
    },
    Group {
        key: "graph.group.secret",
        hue: Some(Hue::Red),
        shape: Shape::Diamond,
    },
    Group {
        key: "graph.group.code",
        hue: Some(Hue::Orange),
        shape: Shape::Square,
    },
    Group {
        key: "graph.group.other",
        hue: None,
        shape: Shape::Circle,
    },
];

/// Which of [`ASSET_GROUPS`] an asset kind is drawn as.
pub fn asset_group(kind: AssetKind) -> usize {
    match kind {
        AssetKind::Origin | AssetKind::Host | AssetKind::CloudResource => 0,
        AssetKind::Endpoint | AssetKind::AiEndpoint | AssetKind::McpServer => 1,
        AssetKind::Parameter => 2,
        AssetKind::Technology | AssetKind::DatabaseInstance | AssetKind::Certificate => 3,
        AssetKind::ExposedSecret | AssetKind::Credential | AssetKind::IdentityPrincipal => 4,
        AssetKind::Repository
        | AssetKind::PackageDependency
        | AssetKind::CiPipeline
        | AssetKind::BinaryArtifact
        | AssetKind::MobileApp
        | AssetKind::SmartContract
        | AssetKind::ClusterWorkload => 5,
        AssetKind::HardwareDevice | AssetKind::DetectionRule => 6,
    }
}

/// The exploration kinds, in legend order (the order the agent walks them).
pub const EXPLORATION_GROUPS: [Group; 5] = [
    Group {
        key: "graph.group.goal",
        hue: Some(Hue::Blue),
        shape: Shape::Circle,
    },
    Group {
        key: "graph.group.intent",
        hue: Some(Hue::Purple),
        shape: Shape::Diamond,
    },
    Group {
        key: "graph.group.action",
        hue: Some(Hue::Orange),
        shape: Shape::Square,
    },
    Group {
        key: "graph.group.outcome",
        hue: Some(Hue::Green),
        shape: Shape::Square,
    },
    Group {
        key: "graph.group.finding",
        hue: Some(Hue::Red),
        shape: Shape::Diamond,
    },
];

pub const EXPLORATION_STATUSES: [ExplorationStatus; 5] = [
    ExplorationStatus::Pending,
    ExplorationStatus::Running,
    ExplorationStatus::Completed,
    ExplorationStatus::Blocked,
    ExplorationStatus::Failed,
];

pub fn exploration_group(kind: ExplorationKind) -> usize {
    match kind {
        ExplorationKind::Goal => 0,
        ExplorationKind::Intent => 1,
        ExplorationKind::Action => 2,
        ExplorationKind::Outcome => 3,
        ExplorationKind::Finding => 4,
    }
}

pub fn exploration_status_index(status: ExplorationStatus) -> usize {
    EXPLORATION_STATUSES
        .iter()
        .position(|&s| s == status)
        .unwrap_or(0)
}

pub fn asset_kind_key(kind: AssetKind) -> &'static str {
    match kind {
        AssetKind::Host => "graph.asset.host",
        AssetKind::Origin => "graph.asset.origin",
        AssetKind::Endpoint => "graph.asset.endpoint",
        AssetKind::Parameter => "graph.asset.parameter",
        AssetKind::Technology => "graph.asset.technology",
        AssetKind::Credential => "graph.asset.credential",
        AssetKind::Repository => "graph.asset.repository",
        AssetKind::PackageDependency => "graph.asset.package",
        AssetKind::CiPipeline => "graph.asset.ci",
        AssetKind::IdentityPrincipal => "graph.asset.principal",
        AssetKind::CloudResource => "graph.asset.cloud",
        AssetKind::ClusterWorkload => "graph.asset.cluster",
        AssetKind::DatabaseInstance => "graph.asset.database",
        AssetKind::BinaryArtifact => "graph.asset.binary",
        AssetKind::MobileApp => "graph.asset.mobile",
        AssetKind::Certificate => "graph.asset.certificate",
        AssetKind::AiEndpoint => "graph.asset.ai_endpoint",
        AssetKind::McpServer => "graph.asset.mcp",
        AssetKind::SmartContract => "graph.asset.contract",
        AssetKind::HardwareDevice => "graph.asset.hardware",
        AssetKind::ExposedSecret => "graph.asset.secret",
        AssetKind::DetectionRule => "graph.asset.rule",
    }
}

fn asset_default_tier(kind: AssetKind) -> usize {
    match kind {
        AssetKind::Origin | AssetKind::Host | AssetKind::CloudResource => 0,
        AssetKind::Endpoint
        | AssetKind::AiEndpoint
        | AssetKind::McpServer
        | AssetKind::Repository
        | AssetKind::BinaryArtifact
        | AssetKind::MobileApp => 1,
        AssetKind::Parameter
        | AssetKind::Technology
        | AssetKind::DatabaseInstance
        | AssetKind::Certificate => 2,
        _ => 3,
    }
}

pub fn exploration_status_key(status: ExplorationStatus) -> &'static str {
    match status {
        ExplorationStatus::Pending => "graph.status.pending",
        ExplorationStatus::Running => "graph.status.running",
        ExplorationStatus::Completed => "graph.status.completed",
        ExplorationStatus::Blocked => "graph.status.blocked",
        ExplorationStatus::Failed => "graph.status.failed",
    }
}

/// The width of a node on the canvas.
pub const NODE_W: f32 = 216.0;
/// The height of a node on the canvas.
pub const NODE_H: f32 = 32.0;
/// Between columns: the room the edges bend in.
const COL_GAP: f32 = 72.0;
/// Between the nodes of a column.
const ROW_GAP: f32 = 16.0;
const MARGIN: f32 = 24.0;
/// The most nodes the canvas draws.
pub const MAX_CANVAS_NODES: usize = 5000;
/// The most edges the canvas draws; the layout says how many there were.
pub const MAX_CANVAS_EDGES: usize = 10_000;
/// The most placeholder slots one edge gets: an edge that crosses more columns than this is
/// drawn as one wire from its source to its target.
pub const MAX_EDGE_SLOTS: usize = 3;
/// The most placeholder slots a whole layout holds; an edge that would pass it is a direct wire.
pub const MAX_PLACEHOLDERS: usize = 8000;
const SWEEPS: usize = 4;

/// A node where the canvas draws it: its box's top left in canvas px.
#[derive(Clone, Debug, PartialEq)]
pub struct LaidNode {
    pub id: String,
    pub label: String,
    /// Index into the canvas's groups (its legend).
    pub group: usize,
    pub x: f32,
    pub y: f32,
    /// The node holds a request, so the message menu opens on it.
    pub menu: bool,
}

/// An edge as the canvas draws it: from the source's right edge to the target's left edge,
/// through the slots it was given in the columns it crosses, so it never runs over a node.
#[derive(Clone, Debug, PartialEq)]
pub struct LaidEdge {
    pub source: String,
    pub target: String,
    /// The relation of the first edge between the two assets: what kind of line it is.
    pub relation: String,
    /// The points the edge passes, joined by horizontal-tangent curves; a pair of points in the
    /// same slot is a straight run through the column.
    pub points: Vec<(f32, f32)>,
}

/// The laid-out canvas.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VisualGraphLayout {
    pub nodes: Vec<LaidNode>,
    pub edges: Vec<LaidEdge>,
    pub width: f32,
    pub height: f32,
    /// How many edges join the nodes in all: more than `edges` holds when the cap cut some.
    pub edges_total: usize,
    /// The placeholder slots the edges were given (at most [`MAX_PLACEHOLDERS`]).
    pub placeholders: usize,
}

/// The edges the canvas draws between `ids`: each `(source, target)` pair once (two relations
/// between the same assets are one line, of the first's relation), self-loops and edges to
/// hidden nodes left out, in the order the edges came, the first [`MAX_CANVAS_EDGES`] of them;
/// and how many there are in all.
fn canvas_edges<'a>(
    ids: &[&'a str],
    edges: &'a [GraphEdgeView],
) -> (Vec<(&'a str, &'a str, &'a str)>, usize) {
    let id_set: HashSet<&str> = ids.iter().copied().collect();
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    let mut kept = Vec::new();
    for e in edges {
        let (s, t) = (e.source.as_str(), e.target.as_str());
        if s == t || !id_set.contains(s) || !id_set.contains(t) {
            continue;
        }
        if seen.insert((s, t)) && kept.len() < MAX_CANVAS_EDGES {
            kept.push((s, t, e.relation.as_str()));
        }
    }
    (kept, seen.len())
}

/// Column depths: the longest path from a root (a node with edges out and none in), so every
/// edge of a DAG points right. A node in a cycle takes one more than the deepest node before
/// it; a cycle nothing leads into and an isolated node take `default_tiers`.
fn compute_layers<'a>(
    ids: &[&'a str],
    pairs: &[(&'a str, &'a str)],
    default_tiers: &HashMap<&str, usize>,
) -> HashMap<&'a str, usize> {
    let mut in_deg: HashMap<&str, usize> = ids.iter().map(|&id| (id, 0)).collect();
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for &(s, t) in pairs {
        adj.entry(s).or_default().push(t);
        *in_deg.entry(t).or_default() += 1;
    }

    // Kahn's order: a node is placed once all its predecessors are.
    let mut depth: HashMap<&'a str, usize> = HashMap::new();
    let mut placed: HashSet<&str> = HashSet::new();
    let mut queue: VecDeque<&'a str> = ids
        .iter()
        .copied()
        .filter(|id| adj.contains_key(id) && in_deg.get(id) == Some(&0))
        .collect();
    for &id in &queue {
        depth.insert(id, 0);
    }
    while let Some(curr) = queue.pop_front() {
        placed.insert(curr);
        let d = depth.get(curr).copied().unwrap_or(0);
        for &next in adj.get(curr).map(Vec::as_slice).unwrap_or_default() {
            let slot = depth.entry(next).or_insert(0);
            *slot = (*slot).max(d + 1);
            if let Some(deg) = in_deg.get_mut(next) {
                *deg = deg.saturating_sub(1);
                if *deg == 0 {
                    queue.push_back(next);
                }
            }
        }
    }

    // The rest sit on cycles: walk on from the cycle nodes a placed node led to.
    let mut queue: VecDeque<&'a str> = ids
        .iter()
        .copied()
        .filter(|id| !placed.contains(id) && depth.contains_key(id))
        .collect();
    while let Some(curr) = queue.pop_front() {
        let d = depth.get(curr).copied().unwrap_or(0);
        for &next in adj.get(curr).map(Vec::as_slice).unwrap_or_default() {
            if !placed.contains(next) && !depth.contains_key(next) {
                depth.insert(next, d + 1);
                queue.push_back(next);
            }
        }
    }

    for &id in ids {
        depth
            .entry(id)
            .or_insert_with(|| default_tiers.get(id).copied().unwrap_or(0));
    }
    depth
}

/// One node to place: its id, label, group and default column.
struct Placed<'a> {
    id: &'a str,
    label: &'a str,
    group: usize,
    tier: usize,
    menu: bool,
}

/// The order of each column after barycenter sweeps: a slot moves to the mean position of the
/// slots it is joined to in the column before (forward) or after (backward), which untangles
/// the edges between columns. `links` joins a slot to one in the next column.
fn order_columns(columns: &mut [Vec<usize>], links: &[(usize, usize)]) {
    let mut ups: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut downs: HashMap<usize, Vec<usize>> = HashMap::new();
    for &(a, b) in links {
        downs.entry(a).or_default().push(b);
        ups.entry(b).or_default().push(a);
    }
    let sort = |column: &mut Vec<usize>, near: &[usize], joined: &HashMap<usize, Vec<usize>>| {
        let pos: HashMap<usize, f32> = near
            .iter()
            .enumerate()
            .map(|(i, &s)| (s, i as f32))
            .collect();
        let mut keyed: Vec<(f32, usize)> = column
            .iter()
            .enumerate()
            .map(|(i, &slot)| {
                let ps: Vec<f32> = joined
                    .get(&slot)
                    .map(|js| js.iter().filter_map(|j| pos.get(j).copied()).collect())
                    .unwrap_or_default();
                let key = if ps.is_empty() {
                    i as f32
                } else {
                    ps.iter().sum::<f32>() / ps.len() as f32
                };
                (key, slot)
            })
            .collect();
        keyed.sort_by(|a, b| a.0.total_cmp(&b.0));
        *column = keyed.into_iter().map(|(_, s)| s).collect();
    };
    for _ in 0..SWEEPS {
        for i in 1..columns.len() {
            let near = columns[i - 1].clone();
            sort(&mut columns[i], &near, &ups);
        }
        for i in (0..columns.len().saturating_sub(1)).rev() {
            let near = columns[i + 1].clone();
            sort(&mut columns[i], &near, &downs);
        }
    }
}

/// Lay `shown` out in layered columns (empty columns closed up): longest-path columns, a
/// placeholder slot for each column an edge crosses, barycenter ordering, each column centred.
fn place(shown: Vec<Placed<'_>>, edges: &[GraphEdgeView]) -> VisualGraphLayout {
    let ids: Vec<&str> = shown.iter().map(|n| n.id).collect();
    #[cfg(test)]
    LAYOUTS_ON_THIS_THREAD.with(|n| n.set(n.get() + 1));
    let (wires, edges_total) = canvas_edges(&ids, edges);
    let pairs: Vec<(&str, &str)> = wires.iter().map(|&(s, t, _)| (s, t)).collect();
    let default_tiers: HashMap<&str, usize> = shown.iter().map(|n| (n.id, n.tier)).collect();
    let depths = compute_layers(&ids, &pairs, &default_tiers);
    // Close up empty columns.
    let used: BTreeMap<usize, usize> = {
        let mut d: Vec<usize> = depths.values().copied().collect();
        d.sort_unstable();
        d.dedup();
        d.into_iter().enumerate().map(|(i, d)| (d, i)).collect()
    };
    let index: HashMap<&str, usize> = ids.iter().enumerate().map(|(i, &id)| (id, i)).collect();
    let layer_of = |id: &str| -> usize {
        depths
            .get(id)
            .and_then(|d| used.get(d))
            .copied()
            .unwrap_or(0)
    };

    // Slots: the nodes first, then one placeholder per column an edge crosses.
    let mut columns: Vec<Vec<usize>> = vec![Vec::new(); used.len().max(1)];
    for (i, node) in shown.iter().enumerate() {
        columns[layer_of(node.id)].push(i);
    }
    let mut slot_layer: Vec<usize> = shown.iter().map(|p| layer_of(p.id)).collect();
    let mut links: Vec<(usize, usize)> = Vec::new();
    let mut placeholders = 0usize;
    // Per edge: the slots it passes, source to target.
    let mut chains: Vec<Vec<usize>> = Vec::with_capacity(pairs.len());
    for &(s, t) in &pairs {
        let (si, ti) = (index[s], index[t]);
        let (ls, lt) = (slot_layer[si], slot_layer[ti]);
        let mut chain = vec![si];
        let between = lt.saturating_sub(ls + 1);
        if lt > ls && between <= MAX_EDGE_SLOTS && placeholders + between <= MAX_PLACEHOLDERS {
            placeholders += between;
            for (layer, column) in columns.iter_mut().enumerate().take(lt).skip(ls + 1) {
                let slot = slot_layer.len();
                slot_layer.push(layer);
                column.push(slot);
                chain.push(slot);
            }
            chain.push(ti);
            for w in chain.windows(2) {
                links.push((w[0], w[1]));
            }
        } else {
            // A back edge of a cycle, or one too long to give slots: drawn straight, it joins
            // no columns.
            chain.push(ti);
        }
        chains.push(chain);
    }
    order_columns(&mut columns, &links);

    let step = NODE_H + ROW_GAP;
    let rows = columns.iter().map(Vec::len).max().unwrap_or(0);
    let mut at: Vec<(f32, f32)> = vec![(0.0, 0.0); slot_layer.len()];
    for (c, column) in columns.iter().enumerate() {
        let x = MARGIN + c as f32 * (NODE_W + COL_GAP);
        let top = MARGIN + (rows - column.len()) as f32 * step * 0.5;
        for (r, &slot) in column.iter().enumerate() {
            at[slot] = (x, top + r as f32 * step);
        }
    }

    let nodes = shown
        .iter()
        .enumerate()
        .map(|(i, p)| LaidNode {
            id: p.id.to_string(),
            label: p.label.to_string(),
            group: p.group,
            x: at[i].0,
            y: at[i].1,
            menu: p.menu,
        })
        .collect();
    let mid = NODE_H * 0.5;
    let edges = wires
        .iter()
        .zip(chains)
        .map(|(&(s, t, relation), chain)| {
            let last = chain.len() - 1;
            let mut points = Vec::with_capacity(chain.len() * 2);
            for (k, &slot) in chain.iter().enumerate() {
                let (x, y) = at[slot];
                if k == 0 {
                    points.push((x + NODE_W, y + mid));
                } else if k == last {
                    points.push((x, y + mid));
                } else {
                    points.push((x, y + mid));
                    points.push((x + NODE_W, y + mid));
                }
            }
            LaidEdge {
                source: s.to_string(),
                target: t.to_string(),
                relation: relation.to_string(),
                points,
            }
        })
        .collect();
    let cols = columns.len() as f32;
    VisualGraphLayout {
        nodes,
        edges,
        width: 2.0 * MARGIN + cols * NODE_W + (cols - 1.0).max(0.0) * COL_GAP,
        height: 2.0 * MARGIN + rows as f32 * step - ROW_GAP,
        edges_total,
        placeholders,
    }
}

#[cfg(test)]
thread_local! {
    /// How many layouts this thread has run: a test of the UI thread asserts it is still 0.
    pub static LAYOUTS_ON_THIS_THREAD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether the message menu opens on `node`: it is a request Repeater can take.
fn asset_has_request(node: &AssetNode) -> bool {
    extract_asset_repeater_seed(node)
        .and_then(|(m, u, b)| build_http_request_for_endpoint(&m, &u, &[], &b))
        .is_some()
}

/// Lay out the asset graph: at most [`MAX_CANVAS_NODES`] of `nodes`.
pub fn build_asset_node_graph<'a>(
    nodes: impl IntoIterator<Item = &'a AssetNode>,
    edges: &[GraphEdgeView],
) -> VisualGraphLayout {
    let shown = nodes
        .into_iter()
        .take(MAX_CANVAS_NODES)
        .map(|n| Placed {
            id: &n.id,
            label: &n.label,
            group: asset_group(n.kind),
            tier: asset_default_tier(n.kind),
            menu: asset_has_request(n),
        })
        .collect();
    place(shown, edges)
}

/// Lay out the exploration graph: at most [`MAX_CANVAS_NODES`] of `nodes`.
pub fn build_exploration_node_graph<'a>(
    nodes: impl IntoIterator<Item = &'a ExplorationNode>,
    edges: &[GraphEdgeView],
) -> VisualGraphLayout {
    let shown = nodes
        .into_iter()
        .take(MAX_CANVAS_NODES)
        .map(|n| Placed {
            id: &n.id,
            label: &n.title,
            group: exploration_group(n.kind),
            tier: exploration_group(n.kind),
            menu: false,
        })
        .collect();
    place(shown, edges)
}

/// Evaluate a Penta Asset DSL expression against an [`AssetNode`] snapshot.
pub fn filter_asset_snapshot_dsl(
    snapshot: &GraphSnapshot<AssetNode>,
    query: &str,
) -> Result<Vec<SearchableAsset>, String> {
    let searchable: Vec<SearchableAsset> = snapshot
        .nodes
        .iter()
        .map(SearchableAsset::from_asset_node)
        .collect();
    filter_assets_dsl(&searchable, query).map_err(|e| e.to_string())
}

/// Why a [`HypothesisRecord`] was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HypothesisError {
    EmptyStatement,
    NoCloseReason,
}

/// Validate a [`HypothesisRecord`] before persistence:
/// - `hypothesis` must not be empty.
/// - Closing a hypothesis (`status == "closed"`) strictly requires a non-empty `close_reason`.
pub fn validate_hypothesis(
    id: String,
    hypothesis: String,
    direction: String,
    status: String,
    close_reason: String,
    new_evidence: String,
    reopen_reason: String,
) -> Result<HypothesisRecord, HypothesisError> {
    let hyp = hypothesis.trim().to_string();
    if hyp.is_empty() {
        return Err(HypothesisError::EmptyStatement);
    }
    let normalized_status = status.trim().to_ascii_lowercase();
    if normalized_status == "closed" && close_reason.trim().is_empty() {
        return Err(HypothesisError::NoCloseReason);
    }
    let dir = if direction.trim().is_empty() {
        "Authorization & state checks".to_string()
    } else {
        direction.trim().to_string()
    };
    Ok(HypothesisRecord {
        id,
        hypothesis: hyp,
        direction: dir,
        status: if normalized_status.is_empty() {
            "open".to_string()
        } else {
            normalized_status
        },
        close_reason: close_reason.trim().to_string(),
        new_evidence: new_evidence.trim().to_string(),
        reopen_reason: reopen_reason.trim().to_string(),
        updated_at_ms: now_ms(),
    })
}

/// Build a raw HTTP/1.1 request string for Repeater from an asset node (if it represents an HTTP
/// origin/endpoint) or an imported API endpoint.
pub fn build_http_request_for_endpoint(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
) -> Option<(String, String, Vec<u8>)> {
    // A node may have been imported from a file: no secret of the workspace is named by one.
    let url = proxy::defuse_handles(url);
    let body = &*proxy::defuse_handles(body);
    let trimmed = url.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return None;
    }
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let (host, path) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, "/"),
    };
    if host.is_empty() {
        return None;
    }
    let m = if method.trim().is_empty() {
        "GET"
    } else {
        method.trim()
    };
    let mut raw = format!("{m} {path} HTTP/1.1\nHost: {host}\n");
    if headers.is_empty() {
        raw.push_str("Accept: */*\n");
        if !body.is_empty() {
            raw.push_str("Content-Type: application/json\n");
        }
    } else {
        for (name, value) in headers {
            if !["host", "content-length"]
                .iter()
                .any(|own| name.eq_ignore_ascii_case(own))
            {
                raw.push_str(&format!("{name}: {value}\n"));
            }
        }
    }
    if !body.is_empty() {
        raw.push_str(&format!("Content-Length: {}\n", body.len()));
    }
    raw.push('\n');
    raw.push_str(body);
    let raw = proxy::defuse_handles(&raw).into_owned();
    Some((trimmed.to_string(), raw, body.as_bytes().to_vec()))
}

/// Extract an actionable `(method, url, body)` seed from an [`AssetNode`] if present.
pub fn extract_asset_repeater_seed(node: &AssetNode) -> Option<(String, String, String)> {
    let meta = &node.metadata;
    let method = meta["method"]
        .as_str()
        .map(|s| s.to_ascii_uppercase())
        .or_else(|| {
            let first = node.label.split_whitespace().next()?;
            matches!(
                first.to_ascii_uppercase().as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            )
            .then(|| first.to_ascii_uppercase())
        })
        .unwrap_or_else(|| "GET".to_string());
    let body = meta["sample_body"]
        .as_str()
        .or_else(|| meta["body"].as_str())
        .unwrap_or("")
        .to_string();

    if let Some(url) = meta["url"]
        .as_str()
        .or_else(|| meta["target"].as_str())
        .or_else(|| meta["endpoint"].as_str())
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
    {
        return Some((method, url.to_string(), body));
    }
    if node.label.starts_with("http://") || node.label.starts_with("https://") {
        return Some((method, node.label.clone(), body));
    }
    if let (Some(host), Some(path)) = (meta["host"].as_str(), meta["path"].as_str()) {
        let base = if host.starts_with("http://") || host.starts_with("https://") {
            host.trim_end_matches('/').to_string()
        } else {
            format!("http://{}", host.trim_end_matches('/'))
        };
        let p = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        return Some((method, format!("{base}{p}"), body));
    }
    None
}

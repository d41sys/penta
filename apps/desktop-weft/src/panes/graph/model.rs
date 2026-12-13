//! Pure domain model for the Attack Graph (Dual Graph) pane: tabs, ingest formats,
//! deterministic layered layout for `weft::kit::NodeGraph`, DSL asset filtering, hypothesis
//! validation, and HTTP endpoint extraction for Repeater handoff.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use penta_agent::ScanFormat;
use penta_core::{
    AssetKind, AssetNode, ExplorationKind, ExplorationNode, ExplorationStatus, GraphEdgeView,
    GraphSnapshot, HypothesisRecord, SearchableAsset, filter_assets_dsl,
};
use weft::kit::{GraphEdge, GraphNode, Tone};

use crate::host::now_ms;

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

    pub const fn label(self) -> &'static str {
        match self {
            GraphTab::AssetGraph => "Asset Graph",
            GraphTab::ExplorationGraph => "Exploration Graph",
            GraphTab::Hypotheses => "Hypotheses",
            GraphTab::Ingest => "Ingest",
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
}

impl IngestKind {
    pub const ALL: [IngestKind; 9] = [
        IngestKind::ApiSchema,
        IngestKind::NmapXml,
        IngestKind::NucleiJsonl,
        IngestKind::HttpxJson,
        IngestKind::FfufJson,
        IngestKind::Sarif,
        IngestKind::TrivyJson,
        IngestKind::CapaJson,
        IngestKind::FlossJson,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            IngestKind::ApiSchema => "OpenAPI / Swagger / GraphQL",
            IngestKind::NmapXml => "Nmap XML (-oX)",
            IngestKind::NucleiJsonl => "Nuclei JSONL (-jsonl)",
            IngestKind::HttpxJson => "httpx JSON (-json)",
            IngestKind::FfufJson => "ffuf JSON (-of json)",
            IngestKind::Sarif => "SARIF 2.1.0",
            IngestKind::TrivyJson => "Trivy JSON (-f json)",
            IngestKind::CapaJson => "capa JSON (-j)",
            IngestKind::FlossJson => "FLOSS JSON (-j)",
        }
    }

    pub const fn scan_format(self) -> Option<ScanFormat> {
        match self {
            IngestKind::ApiSchema => None,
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
        }
    }
}

/// Positioned `NodeGraph` data ready for rendering inside `ZoomPan`.
#[derive(Clone, Debug)]
pub struct VisualGraphLayout {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub width: f32,
    pub height: f32,
}

const COL_STEP: f32 = 220.0;
const ROW_STEP: f32 = 112.0;
const MARGIN: f32 = 24.0;
const MAX_CANVAS_NODES: usize = 60;

fn short_label(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

pub fn asset_kind_label(kind: AssetKind) -> &'static str {
    match kind {
        AssetKind::Host => "host",
        AssetKind::Origin => "origin",
        AssetKind::Endpoint => "endpoint",
        AssetKind::Parameter => "parameter",
        AssetKind::Technology => "technology",
        AssetKind::Credential => "credential",
        AssetKind::Repository => "repository",
        AssetKind::PackageDependency => "package",
        AssetKind::CiPipeline => "ci_pipeline",
        AssetKind::IdentityPrincipal => "principal",
        AssetKind::CloudResource => "cloud",
        AssetKind::ClusterWorkload => "cluster",
        AssetKind::DatabaseInstance => "database",
        AssetKind::BinaryArtifact => "binary",
        AssetKind::MobileApp => "mobile_app",
        AssetKind::Certificate => "certificate",
        AssetKind::AiEndpoint => "ai_endpoint",
        AssetKind::McpServer => "mcp_server",
        AssetKind::SmartContract => "contract",
        AssetKind::HardwareDevice => "hardware",
        AssetKind::ExposedSecret => "secret",
        AssetKind::DetectionRule => "rule",
    }
}

pub fn asset_kind_tone(kind: AssetKind) -> Tone {
    match kind {
        AssetKind::Origin | AssetKind::Host | AssetKind::AiEndpoint | AssetKind::McpServer => {
            Tone::Accent
        }
        AssetKind::ExposedSecret | AssetKind::Credential => Tone::Danger,
        AssetKind::Parameter | AssetKind::Certificate | AssetKind::DetectionRule => Tone::Warning,
        AssetKind::Technology | AssetKind::DatabaseInstance => Tone::Success,
        _ => Tone::Neutral,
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

pub fn exploration_kind_label(kind: ExplorationKind) -> &'static str {
    match kind {
        ExplorationKind::Goal => "goal",
        ExplorationKind::Intent => "intent",
        ExplorationKind::Action => "action",
        ExplorationKind::Outcome => "outcome",
        ExplorationKind::Finding => "finding",
    }
}

pub fn exploration_status_label(status: ExplorationStatus) -> &'static str {
    match status {
        ExplorationStatus::Pending => "pending",
        ExplorationStatus::Running => "running",
        ExplorationStatus::Completed => "completed",
        ExplorationStatus::Blocked => "blocked",
        ExplorationStatus::Failed => "failed",
    }
}

pub fn exploration_node_tone(kind: ExplorationKind, status: ExplorationStatus) -> Tone {
    if kind == ExplorationKind::Finding || status == ExplorationStatus::Failed {
        return Tone::Danger;
    }
    match status {
        ExplorationStatus::Completed => Tone::Success,
        ExplorationStatus::Blocked => Tone::Warning,
        ExplorationStatus::Running => Tone::Accent,
        ExplorationStatus::Pending => match kind {
            ExplorationKind::Goal => Tone::Accent,
            _ => Tone::Neutral,
        },
        ExplorationStatus::Failed => Tone::Danger,
    }
}

fn exploration_default_tier(kind: ExplorationKind) -> usize {
    match kind {
        ExplorationKind::Goal => 0,
        ExplorationKind::Intent => 1,
        ExplorationKind::Action => 2,
        ExplorationKind::Outcome => 3,
        ExplorationKind::Finding => 4,
    }
}

/// Assign deterministic column depths using topological BFS over edges, falling back to
/// `default_tier` for isolated or cyclic nodes.
fn compute_layers(
    ids: &[&str],
    edges: &[GraphEdgeView],
    default_tiers: &HashMap<&str, usize>,
) -> HashMap<String, usize> {
    let id_set: HashSet<&str> = ids.iter().copied().collect();
    let mut in_deg: HashMap<&str, usize> = ids.iter().map(|&id| (id, 0)).collect();
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut has_incident: HashSet<&str> = HashSet::new();

    for e in edges {
        if id_set.contains(e.source.as_str())
            && id_set.contains(e.target.as_str())
            && e.source != e.target
        {
            adj.entry(e.source.as_str())
                .or_default()
                .push(e.target.as_str());
            *in_deg.entry(e.target.as_str()).or_default() += 1;
            has_incident.insert(e.source.as_str());
            has_incident.insert(e.target.as_str());
        }
    }

    let mut depth: HashMap<String, usize> = HashMap::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    for &id in ids {
        if has_incident.contains(id) && in_deg.get(id).copied().unwrap_or(0) == 0 {
            depth.insert(id.to_string(), 0);
            queue.push_back(id);
        }
    }

    let mut visited_steps = 0usize;
    let max_steps = ids.len().saturating_mul(ids.len().max(1)).max(64);
    while let Some(curr) = queue.pop_front() {
        visited_steps += 1;
        if visited_steps > max_steps {
            break;
        }
        let d = depth.get(curr).copied().unwrap_or(0);
        if let Some(neighbors) = adj.get(curr) {
            for &next in neighbors {
                let cand = d + 1;
                let entry = depth.entry(next.to_string()).or_insert(0);
                if cand > *entry && cand <= 12 {
                    *entry = cand;
                    queue.push_back(next);
                }
            }
        }
    }

    for &id in ids {
        depth
            .entry(id.to_string())
            .or_insert_with(|| default_tiers.get(id).copied().unwrap_or(0));
    }
    depth
}

/// Lay out Asset Graph nodes & edges into positioned `weft::kit::NodeGraph` primitives.
pub fn build_asset_node_graph(nodes: &[AssetNode], edges: &[GraphEdgeView]) -> VisualGraphLayout {
    let shown: Vec<&AssetNode> = nodes.iter().take(MAX_CANVAS_NODES).collect();
    let ids: Vec<&str> = shown.iter().map(|n| n.id.as_str()).collect();
    let id_set: HashSet<&str> = ids.iter().copied().collect();
    let default_tiers: HashMap<&str, usize> = shown
        .iter()
        .map(|n| (n.id.as_str(), asset_default_tier(n.kind)))
        .collect();

    let layers = compute_layers(&ids, edges, &default_tiers);
    let mut by_col: BTreeMap<usize, Vec<&AssetNode>> = BTreeMap::new();
    for n in &shown {
        let col = layers.get(&n.id).copied().unwrap_or(0);
        by_col.entry(col).or_default().push(*n);
    }

    let mut has_in: HashSet<&str> = HashSet::new();
    let mut has_out: HashSet<&str> = HashSet::new();
    let mut graph_edges = Vec::new();
    for e in edges {
        if id_set.contains(e.source.as_str())
            && id_set.contains(e.target.as_str())
            && e.source != e.target
        {
            has_out.insert(e.source.as_str());
            has_in.insert(e.target.as_str());
            graph_edges.push(GraphEdge::new(e.source.clone(), 0, e.target.clone(), 0));
        }
    }

    let mut graph_nodes = Vec::with_capacity(shown.len());
    let mut max_x = 560.0_f32;
    let mut max_y = 260.0_f32;
    for (col_idx, (_, col_nodes)) in by_col.iter().enumerate() {
        for (row_idx, node) in col_nodes.iter().enumerate() {
            let x = MARGIN + col_idx as f32 * COL_STEP;
            let y = MARGIN + row_idx as f32 * ROW_STEP;
            max_x = max_x.max(x + 190.0);
            max_y = max_y.max(y + 104.0);
            let mut gn = GraphNode::new(node.id.clone(), short_label(&node.label, 18), x, y)
                .subtitle(asset_kind_label(node.kind))
                .tone(asset_kind_tone(node.kind));
            if has_in.contains(node.id.as_str()) {
                gn = gn.inputs(["in"]);
            }
            if has_out.contains(node.id.as_str()) {
                gn = gn.outputs(["out"]);
            }
            graph_nodes.push(gn);
        }
    }

    VisualGraphLayout {
        nodes: graph_nodes,
        edges: graph_edges,
        width: max_x + MARGIN,
        height: max_y + MARGIN,
    }
}

/// Lay out Exploration Graph nodes & edges into positioned `weft::kit::NodeGraph` primitives.
pub fn build_exploration_node_graph(
    nodes: &[ExplorationNode],
    edges: &[GraphEdgeView],
) -> VisualGraphLayout {
    let shown: Vec<&ExplorationNode> = nodes.iter().take(MAX_CANVAS_NODES).collect();
    let ids: Vec<&str> = shown.iter().map(|n| n.id.as_str()).collect();
    let id_set: HashSet<&str> = ids.iter().copied().collect();
    let default_tiers: HashMap<&str, usize> = shown
        .iter()
        .map(|n| (n.id.as_str(), exploration_default_tier(n.kind)))
        .collect();

    let layers = compute_layers(&ids, edges, &default_tiers);
    let mut by_col: BTreeMap<usize, Vec<&ExplorationNode>> = BTreeMap::new();
    for n in &shown {
        let col = layers.get(&n.id).copied().unwrap_or(0);
        by_col.entry(col).or_default().push(*n);
    }

    let mut has_in: HashSet<&str> = HashSet::new();
    let mut has_out: HashSet<&str> = HashSet::new();
    let mut graph_edges = Vec::new();
    for e in edges {
        if id_set.contains(e.source.as_str())
            && id_set.contains(e.target.as_str())
            && e.source != e.target
        {
            has_out.insert(e.source.as_str());
            has_in.insert(e.target.as_str());
            graph_edges.push(GraphEdge::new(e.source.clone(), 0, e.target.clone(), 0));
        }
    }

    let mut graph_nodes = Vec::with_capacity(shown.len());
    let mut max_x = 560.0_f32;
    let mut max_y = 260.0_f32;
    for (col_idx, (_, col_nodes)) in by_col.iter().enumerate() {
        for (row_idx, node) in col_nodes.iter().enumerate() {
            let x = MARGIN + col_idx as f32 * COL_STEP;
            let y = MARGIN + row_idx as f32 * ROW_STEP;
            max_x = max_x.max(x + 190.0);
            max_y = max_y.max(y + 104.0);
            let sub = format!(
                "{} · {}",
                exploration_kind_label(node.kind),
                exploration_status_label(node.status)
            );
            let mut gn = GraphNode::new(node.id.clone(), short_label(&node.title, 18), x, y)
                .subtitle(sub)
                .tone(exploration_node_tone(node.kind, node.status));
            if has_in.contains(node.id.as_str()) {
                gn = gn.inputs(["in"]);
            }
            if has_out.contains(node.id.as_str()) {
                gn = gn.outputs(["out"]);
            }
            graph_nodes.push(gn);
        }
    }

    VisualGraphLayout {
        nodes: graph_nodes,
        edges: graph_edges,
        width: max_x + MARGIN,
        height: max_y + MARGIN,
    }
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
) -> Result<HypothesisRecord, String> {
    let hyp = hypothesis.trim().to_string();
    if hyp.is_empty() {
        return Err("hypothesis statement must not be empty".to_string());
    }
    let normalized_status = status.trim().to_ascii_lowercase();
    if normalized_status == "closed" && close_reason.trim().is_empty() {
        return Err("closing a hypothesis requires a non-empty close_reason".to_string());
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
    body: &str,
) -> Option<(String, String, Vec<u8>)> {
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
    let mut raw = format!("{m} {path} HTTP/1.1\nHost: {host}\nAccept: */*\n");
    if !body.is_empty() {
        raw.push_str("Content-Type: application/json\n");
        raw.push_str(&format!("Content-Length: {}\n", body.len()));
    }
    raw.push('\n');
    raw.push_str(body);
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

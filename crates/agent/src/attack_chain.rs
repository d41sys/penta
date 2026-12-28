//! Deterministic cross-plane attack-path chaining engine.
//!
//! Correlates security signals across independent analysis planes (`NetworkRecon`,
//! `StaticBinary`, `MobileApk`, `JavaScript`, `CredentialVault`, `WebProxyApi`) into
//! ranked, cycle-free, bounded kill-chain paths while redacting any credential literals.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum number of input signals processed by the chaining engine.
pub const MAX_CHAIN_SIGNALS: usize = 2_048;
/// Maximum number of steps in any synthesized attack-path chain.
pub const MAX_CHAIN_DEPTH: usize = 6;
/// Maximum number of ranked attack-path chains returned in a report.
pub const MAX_CHAIN_RESULTS: usize = 64;
/// Maximum number of normalized pivot keys indexed per signal.
pub const MAX_PIVOTS_PER_SIGNAL: usize = 16;

const MAX_OUTGOING_EDGES_PER_NODE: usize = 16;
const MAX_SIGNALS_PER_PIVOT_BUCKET: usize = 128;
const MAX_DFS_EXPANSIONS: usize = 8_192;
const MAX_CANDIDATE_CHAINS: usize = 512;

/// Analysis plane that originated a security signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalPlane {
    NetworkRecon,
    StaticBinary,
    MobileApk,
    JavaScript,
    CredentialVault,
    WebProxyApi,
}

impl SignalPlane {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkRecon => "network_recon",
            Self::StaticBinary => "static_binary",
            Self::MobileApk => "mobile_apk",
            Self::JavaScript => "javascript",
            Self::CredentialVault => "credential_vault",
            Self::WebProxyApi => "web_proxy_api",
        }
    }

    #[must_use]
    const fn ordering_rank(self) -> u8 {
        match self {
            Self::NetworkRecon => 0,
            Self::StaticBinary => 1,
            Self::MobileApk => 2,
            Self::JavaScript => 3,
            Self::CredentialVault => 4,
            Self::WebProxyApi => 5,
        }
    }
}

/// Ordered severity scale for cross-plane signals and chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl SignalSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    #[must_use]
    pub const fn weight(self) -> u32 {
        match self {
            Self::Info => 10,
            Self::Low => 25,
            Self::Medium => 50,
            Self::High => 75,
            Self::Critical => 100,
        }
    }

    #[must_use]
    const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

/// Normalized security signal emitted by any Penta analysis plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaneSignal {
    pub id: String,
    pub plane: SignalPlane,
    pub category: String,
    pub title: String,
    pub severity: SignalSeverity,
    pub target_host: String,
    pub endpoint_or_symbol: String,
    #[serde(default)]
    pub pivot_keys: Vec<String>,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub mitre_attack: Option<String>,
    #[serde(default)]
    pub evidence_summary: String,
}

/// One concrete step inside a synthesized cross-plane attack path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathStep {
    pub step_index: usize,
    pub signal_id: String,
    pub plane: SignalPlane,
    pub category: String,
    pub title: String,
    pub severity: SignalSeverity,
    pub target_host: String,
    pub endpoint_or_symbol: String,
    pub pivot_from_previous: Vec<String>,
    pub stage_label: String,
    pub cwe: Option<String>,
    pub mitre_attack: Option<String>,
    pub sanitized_evidence: String,
}

/// Ranked multi-step attack chain crossing one or more analysis planes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathChain {
    pub chain_id: String,
    pub title: String,
    pub composite_score: u32,
    pub max_severity: SignalSeverity,
    pub planes_crossed: Vec<SignalPlane>,
    pub steps: Vec<AttackPathStep>,
    pub mitre_techniques: Vec<String>,
    pub owasp_categories: Vec<String>,
    pub summary: String,
}

/// Configuration knobs for `build_attack_path_chains` (hard-clamped to engine safety bounds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackChainConfig {
    pub max_depth: usize,
    pub max_results: usize,
    pub min_steps: usize,
    pub require_cross_plane: bool,
    pub min_severity: SignalSeverity,
}

impl Default for AttackChainConfig {
    fn default() -> Self {
        Self {
            max_depth: MAX_CHAIN_DEPTH,
            max_results: MAX_CHAIN_RESULTS,
            min_steps: 2,
            require_cross_plane: true,
            min_severity: SignalSeverity::Info,
        }
    }
}

/// Deterministic output report from `build_attack_path_chains`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackChainReport {
    pub input_signal_count: usize,
    pub processed_signal_count: usize,
    pub truncated_signals: usize,
    pub total_edges: usize,
    pub chains: Vec<AttackPathChain>,
}

#[derive(Debug, Clone)]
struct IndexedSignal {
    signal: PlaneSignal,
    stage: u8,
    topo_key: (u8, u8, u8, u8),
    pivot_ids: Vec<usize>,
}

#[derive(Debug, Clone)]
struct PivotTable {
    names: Vec<String>,
    is_specific: Vec<bool>,
}

#[derive(Debug, Clone)]
struct CausalEdge {
    to: usize,
    shared_pivot_ids: Vec<usize>,
    specific_pivot_count: usize,
    cross_plane: bool,
}

#[derive(Debug, Clone)]
struct CandidateChain {
    node_indices: Vec<usize>,
    edge_pivots: Vec<Vec<String>>,
    planes_crossed: Vec<SignalPlane>,
    max_severity: SignalSeverity,
    composite_score: u32,
    chain_id: String,
}

/// Deterministically synthesize ranked, cycle-free cross-plane attack-path chains from signals.
#[must_use]
pub fn build_attack_path_chains(
    signals: &[PlaneSignal],
    config: &AttackChainConfig,
) -> AttackChainReport {
    let input_signal_count = signals.len();
    let max_depth = config.max_depth.clamp(2, MAX_CHAIN_DEPTH);
    let max_results = config.max_results.clamp(1, MAX_CHAIN_RESULTS);
    let min_steps = config.min_steps.clamp(2, max_depth);

    // Filter by minimum severity and canonicalize order BEFORE truncation so output is
    // 100% invariant to input shuffling.
    let mut canonical_inputs: Vec<PlaneSignal> = signals
        .iter()
        .filter(|s| s.severity >= config.min_severity)
        .cloned()
        .collect();
    let truncated_signals = canonical_inputs.len().saturating_sub(MAX_CHAIN_SIGNALS);
    if canonical_inputs.len() > MAX_CHAIN_SIGNALS {
        canonical_inputs.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.plane.cmp(&b.plane))
                .then_with(|| a.target_host.cmp(&b.target_host))
                .then_with(|| a.endpoint_or_symbol.cmp(&b.endpoint_or_symbol))
                .then_with(|| a.title.cmp(&b.title))
        });
        canonical_inputs.truncate(MAX_CHAIN_SIGNALS);
    }

    // Re-sort retained slice into deterministic topological / ID order for stable indexing.
    canonical_inputs.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| a.plane.cmp(&b.plane))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.target_host.cmp(&b.target_host))
            .then_with(|| a.endpoint_or_symbol.cmp(&b.endpoint_or_symbol))
            .then_with(|| a.title.cmp(&b.title))
    });

    let (nodes, pivot_table) = index_signals(canonical_inputs);
    let processed_signal_count = nodes.len();

    if processed_signal_count < min_steps {
        return AttackChainReport {
            input_signal_count,
            processed_signal_count,
            truncated_signals,
            total_edges: 0,
            chains: Vec::new(),
        };
    }

    let adjacency = build_causal_adjacency(&nodes, &pivot_table);
    let total_edges: usize = adjacency.iter().map(Vec::len).sum();
    let candidates = traverse_chains_iteratively(
        &nodes,
        &adjacency,
        &pivot_table,
        max_depth,
        min_steps,
        config.require_cross_plane,
    );
    let deduped = deduplicate_subset_chains(candidates);
    let mut sanitized_cache: Vec<Option<(String, String)>> = vec![None; nodes.len()];
    let chains: Vec<AttackPathChain> = deduped
        .into_iter()
        .take(max_results)
        .map(|cand| materialize_chain(&nodes, &mut sanitized_cache, cand))
        .collect();

    AttackChainReport {
        input_signal_count,
        processed_signal_count,
        truncated_signals,
        total_edges,
        chains,
    }
}

fn index_signals(signals: Vec<PlaneSignal>) -> (Vec<IndexedSignal>, PivotTable) {
    let mut raw_pivots_per_signal: Vec<BTreeSet<String>> = Vec::with_capacity(signals.len());
    let mut all_pivots = BTreeSet::new();
    for sig in &signals {
        let pivots = extract_normalized_pivots(sig);
        for p in &pivots {
            all_pivots.insert(p.clone());
        }
        raw_pivots_per_signal.push(pivots);
    }

    let mut pivot_to_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut names = Vec::with_capacity(all_pivots.len());
    let mut is_specific = Vec::with_capacity(all_pivots.len());
    for p in all_pivots {
        let id = names.len();
        is_specific.push(!p.starts_with("host:"));
        pivot_to_id.insert(p.clone(), id);
        names.push(p);
    }

    let nodes = signals
        .into_iter()
        .zip(raw_pivots_per_signal)
        .map(|(signal, pivots)| {
            let haystack = signal_classification_haystack(&signal);
            let stage = classify_kill_chain_stage(&signal, &haystack);
            let sub_stage = classify_sub_stage(&haystack);
            let topo_key = (
                stage,
                signal.plane.ordering_rank(),
                signal.severity.rank(),
                sub_stage,
            );
            let pivot_ids: Vec<usize> = pivots
                .iter()
                .filter_map(|p| pivot_to_id.get(p).copied())
                .collect();

            IndexedSignal {
                signal,
                stage,
                topo_key,
                pivot_ids,
            }
        })
        .collect();

    (nodes, PivotTable { names, is_specific })
}

fn signal_classification_haystack(signal: &PlaneSignal) -> String {
    format!(
        "{} {} {}",
        signal.category.to_ascii_lowercase(),
        signal.title.to_ascii_lowercase(),
        signal.cwe.as_deref().unwrap_or("").to_ascii_lowercase()
    )
}

fn classify_kill_chain_stage(signal: &PlaneSignal, haystack: &str) -> u8 {
    match signal.plane {
        SignalPlane::NetworkRecon => 0,
        SignalPlane::StaticBinary | SignalPlane::MobileApk | SignalPlane::JavaScript => 1,
        SignalPlane::CredentialVault => 2,
        SignalPlane::WebProxyApi => {
            if is_high_impact_compromise(haystack) {
                4
            } else {
                3
            }
        }
    }
}

fn classify_sub_stage(haystack: &str) -> u8 {
    if contains_any(
        haystack,
        &[
            "rce",
            "takeover",
            "exfil",
            "privesc",
            "privilege_escalation",
            "admin_write",
            "data_compromise",
        ],
    ) {
        3
    } else if contains_any(
        haystack,
        &[
            "api3",
            "bopla",
            "mass_assignment",
            "cwe-915",
            "sqli",
            "cwe-89",
        ],
    ) {
        2
    } else if contains_any(
        haystack,
        &[
            "api5",
            "bfla",
            "api1",
            "bola",
            "idor",
            "api2",
            "broken_auth",
            "ssrf",
            "cwe-639",
            "cwe-285",
            "cwe-862",
        ],
    ) {
        1
    } else {
        0
    }
}

fn is_high_impact_compromise(haystack: &str) -> bool {
    contains_any(
        haystack,
        &[
            "api3",
            "bopla",
            "mass_assignment",
            "mass assignment",
            "excessive_data",
            "cwe-915",
            "cwe-213",
            "privesc",
            "privilege_escalation",
            "privilege escalation",
            "rce",
            "command_injection",
            "sqli",
            "sql_injection",
            "cwe-89",
            "cwe-78",
            "exfil",
            "takeover",
            "account_takeover",
            "admin_write",
            "data_compromise",
            "data_leak",
        ],
    )
}

fn stage_label_for(stage: u8, plane: SignalPlane) -> &'static str {
    match stage {
        0 => "Reconnaissance & Surface Discovery",
        1 => match plane {
            SignalPlane::StaticBinary => "Binary / Artifact Extraction",
            SignalPlane::MobileApk => "Mobile Client Extraction",
            SignalPlane::JavaScript => "Client-Side JS Analysis",
            _ => "Artifact Discovery",
        },
        2 => "Credential / Identity Leverage",
        3 => "Authorization & Access Exploitation",
        _ => "Privilege Escalation & Data Impact",
    }
}

fn build_causal_adjacency(
    nodes: &[IndexedSignal],
    pivot_table: &PivotTable,
) -> Vec<Vec<CausalEdge>> {
    let mut pivot_to_nodes: Vec<Vec<usize>> = vec![Vec::new(); pivot_table.names.len()];
    for (idx, node) in nodes.iter().enumerate() {
        for &pivot_id in &node.pivot_ids {
            let bucket = &mut pivot_to_nodes[pivot_id];
            if bucket.len() < MAX_SIGNALS_PER_PIVOT_BUCKET {
                bucket.push(idx);
            }
        }
    }

    let mut adjacency: Vec<Vec<CausalEdge>> = vec![Vec::new(); nodes.len()];
    let mut shared_for_dst: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut touched_dsts: Vec<usize> = Vec::with_capacity(MAX_SIGNALS_PER_PIVOT_BUCKET);

    for (src_idx, src) in nodes.iter().enumerate() {
        touched_dsts.clear();
        for &pivot_id in &src.pivot_ids {
            for &dst_idx in &pivot_to_nodes[pivot_id] {
                if dst_idx == src_idx {
                    continue;
                }
                let dst = &nodes[dst_idx];
                if !is_causal_progression(src, dst) {
                    continue;
                }
                if shared_for_dst[dst_idx].is_empty() {
                    touched_dsts.push(dst_idx);
                }
                shared_for_dst[dst_idx].push(pivot_id);
            }
        }

        let mut edges: Vec<CausalEdge> = Vec::with_capacity(touched_dsts.len());
        for &dst_idx in &touched_dsts {
            let mut shared_ids = std::mem::take(&mut shared_for_dst[dst_idx]);
            shared_ids.sort_unstable();
            shared_ids.dedup();
            let dst = &nodes[dst_idx];
            let cross_plane = src.signal.plane != dst.signal.plane;
            let specific_pivot_count = shared_ids
                .iter()
                .filter(|&&pid| pivot_table.is_specific[pid])
                .count();
            // Same-plane edges require either a specific non-host pivot (shared path/symbol/cred)
            // or a direct kill-chain stage escalation (e.g. API5 BFLA -> API3 BOPLA).
            if !cross_plane && specific_pivot_count == 0 && src.stage == dst.stage {
                continue;
            }
            edges.push(CausalEdge {
                to: dst_idx,
                shared_pivot_ids: shared_ids,
                specific_pivot_count,
                cross_plane,
            });
        }

        // Deterministic priority ordering before capping fanout.
        edges.sort_by(|a, b| {
            b.cross_plane
                .cmp(&a.cross_plane)
                .then_with(|| b.specific_pivot_count.cmp(&a.specific_pivot_count))
                .then_with(|| {
                    nodes[b.to]
                        .signal
                        .severity
                        .cmp(&nodes[a.to].signal.severity)
                })
                .then_with(|| nodes[b.to].stage.cmp(&nodes[a.to].stage))
                .then_with(|| nodes[a.to].signal.id.cmp(&nodes[b.to].signal.id))
        });
        edges.truncate(MAX_OUTGOING_EDGES_PER_NODE);
        adjacency[src_idx] = edges;
    }

    adjacency
}

fn is_causal_progression(src: &IndexedSignal, dst: &IndexedSignal) -> bool {
    if src.stage < dst.stage {
        return true;
    }
    if src.stage == dst.stage {
        return src.topo_key < dst.topo_key;
    }
    false
}

struct BacktrackFrame {
    node: usize,
    next_edge_idx: usize,
    had_extension: bool,
}

fn traverse_chains_iteratively(
    nodes: &[IndexedSignal],
    adjacency: &[Vec<CausalEdge>],
    pivot_table: &PivotTable,
    max_depth: usize,
    min_steps: usize,
    require_cross_plane: bool,
) -> Vec<CandidateChain> {
    // Prioritize roots from earlier kill-chain stages and higher severity deterministically.
    let mut start_indices: Vec<usize> = (0..nodes.len())
        .filter(|&i| !adjacency[i].is_empty())
        .collect();
    start_indices.sort_by(|&a, &b| {
        nodes[a]
            .stage
            .cmp(&nodes[b].stage)
            .then_with(|| nodes[b].signal.severity.cmp(&nodes[a].signal.severity))
            .then_with(|| nodes[a].signal.id.cmp(&nodes[b].signal.id))
    });

    let mut candidates = Vec::new();
    let mut seen_chain_ids = BTreeSet::new();
    let mut expansions = 0_usize;

    let mut visited = vec![false; nodes.len()];
    let mut path: Vec<usize> = Vec::with_capacity(max_depth);
    let mut taken_edges: Vec<(usize, usize)> = Vec::with_capacity(max_depth);
    let mut stack: Vec<BacktrackFrame> = Vec::with_capacity(max_depth);

    for start_idx in start_indices {
        if expansions >= MAX_DFS_EXPANSIONS || candidates.len() >= MAX_CANDIDATE_CHAINS {
            break;
        }
        path.clear();
        taken_edges.clear();
        stack.clear();

        visited[start_idx] = true;
        path.push(start_idx);
        stack.push(BacktrackFrame {
            node: start_idx,
            next_edge_idx: 0,
            had_extension: false,
        });

        while let Some(frame) = stack.last_mut() {
            if expansions >= MAX_DFS_EXPANSIONS || candidates.len() >= MAX_CANDIDATE_CHAINS {
                break;
            }
            let current = frame.node;
            let edges = &adjacency[current];
            let can_descend = path.len() < max_depth;

            let mut pushed_child = None;
            if can_descend {
                while frame.next_edge_idx < edges.len() {
                    let edge_idx = frame.next_edge_idx;
                    frame.next_edge_idx += 1;
                    let next_node = edges[edge_idx].to;
                    if !visited[next_node] {
                        frame.had_extension = true;
                        pushed_child = Some((current, edge_idx, next_node));
                        break;
                    }
                }
            }

            if let Some((parent, edge_idx, next_node)) = pushed_child {
                expansions = expansions.saturating_add(1);
                visited[next_node] = true;
                path.push(next_node);
                taken_edges.push((parent, edge_idx));
                stack.push(BacktrackFrame {
                    node: next_node,
                    next_edge_idx: 0,
                    had_extension: false,
                });
            } else {
                let had_extension = frame.had_extension;
                if !had_extension && path.len() >= min_steps {
                    let mut edge_pivots = Vec::with_capacity(path.len());
                    let mut edge_specific = Vec::with_capacity(path.len());
                    edge_pivots.push(Vec::new());
                    edge_specific.push(0);
                    for &(parent, edge_idx) in &taken_edges {
                        let edge = &adjacency[parent][edge_idx];
                        edge_pivots.push(
                            edge.shared_pivot_ids
                                .iter()
                                .map(|&pid| pivot_table.names[pid].clone())
                                .collect(),
                        );
                        edge_specific.push(edge.specific_pivot_count);
                    }
                    if let Some(candidate) = build_candidate(
                        nodes,
                        path.clone(),
                        edge_pivots,
                        &edge_specific,
                        require_cross_plane,
                    ) && seen_chain_ids.insert(candidate.chain_id.clone())
                    {
                        candidates.push(candidate);
                    }
                }
                stack.pop();
                if let Some(popped) = path.pop() {
                    visited[popped] = false;
                }
                taken_edges.pop();
            }
        }

        // Clean up visited flags if budget exited mid-traversal.
        for &node_idx in &path {
            visited[node_idx] = false;
        }
    }

    candidates
}

fn build_candidate(
    nodes: &[IndexedSignal],
    node_indices: Vec<usize>,
    edge_pivots: Vec<Vec<String>>,
    edge_specific_counts: &[usize],
    require_cross_plane: bool,
) -> Option<CandidateChain> {
    let mut planes_set = BTreeSet::new();
    let mut max_severity = SignalSeverity::Info;
    let mut total_severity_weight = 0_u32;
    let mut step_ids = Vec::with_capacity(node_indices.len());

    for &idx in &node_indices {
        let node = &nodes[idx];
        planes_set.insert(node.signal.plane);
        if node.signal.severity > max_severity {
            max_severity = node.signal.severity;
        }
        total_severity_weight = total_severity_weight.saturating_add(node.signal.severity.weight());
        step_ids.push(node.signal.id.as_str());
    }

    if require_cross_plane && planes_set.len() < 2 {
        return None;
    }

    let planes_crossed: Vec<SignalPlane> = planes_set.into_iter().collect();
    let step_count = u32::try_from(node_indices.len()).unwrap_or(1);
    let avg_severity = total_severity_weight / step_count.max(1);
    let plane_diversity_score = u32::try_from(planes_crossed.len())
        .unwrap_or(1)
        .saturating_mul(120);
    let max_severity_score = max_severity.weight().saturating_mul(4);
    let synergy_steps = step_count.saturating_sub(1).saturating_mul(35);
    let specific_bonus: u32 = edge_specific_counts
        .iter()
        .skip(1)
        .map(|&c| if c > 0 { 25_u32 } else { 0_u32 })
        .sum();
    let composite_score = max_severity_score
        .saturating_add(plane_diversity_score)
        .saturating_add(avg_severity)
        .saturating_add(synergy_steps)
        .saturating_add(specific_bonus)
        .min(1_000);

    let chain_id = compute_chain_id(&step_ids);

    Some(CandidateChain {
        node_indices,
        edge_pivots,
        planes_crossed,
        max_severity,
        composite_score,
        chain_id,
    })
}

fn deduplicate_subset_chains(mut candidates: Vec<CandidateChain>) -> Vec<CandidateChain> {
    // Sort longest & highest-scoring chains first so strict subsets are pruned deterministically.
    candidates.sort_by(|a, b| {
        b.node_indices
            .len()
            .cmp(&a.node_indices.len())
            .then_with(|| b.composite_score.cmp(&a.composite_score))
            .then_with(|| b.planes_crossed.len().cmp(&a.planes_crossed.len()))
            .then_with(|| a.chain_id.cmp(&b.chain_id))
    });

    let mut kept: Vec<(Vec<usize>, CandidateChain)> = Vec::new();
    for cand in candidates {
        let mut sorted_nodes = cand.node_indices.clone();
        sorted_nodes.sort_unstable();
        let is_subset = kept
            .iter()
            .any(|(existing, _)| is_sorted_subset(&sorted_nodes, existing));
        if !is_subset {
            kept.push((sorted_nodes, cand));
        }
    }

    let mut final_chains: Vec<CandidateChain> = kept.into_iter().map(|(_, c)| c).collect();
    final_chains.sort_by(|a, b| {
        Reverse(a.composite_score)
            .cmp(&Reverse(b.composite_score))
            .then_with(|| Reverse(a.max_severity).cmp(&Reverse(b.max_severity)))
            .then_with(|| Reverse(a.planes_crossed.len()).cmp(&Reverse(b.planes_crossed.len())))
            .then_with(|| a.chain_id.cmp(&b.chain_id))
    });
    final_chains
}

fn is_sorted_subset(sub: &[usize], sup: &[usize]) -> bool {
    if sub.len() > sup.len() {
        return false;
    }
    let mut i = 0;
    let mut j = 0;
    while i < sub.len() && j < sup.len() {
        match sub[i].cmp(&sup[j]) {
            std::cmp::Ordering::Less => return false,
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Greater => {
                j += 1;
            }
        }
    }
    i == sub.len()
}

fn materialize_chain(
    nodes: &[IndexedSignal],
    sanitized_cache: &mut [Option<(String, String)>],
    cand: CandidateChain,
) -> AttackPathChain {
    let mut steps = Vec::with_capacity(cand.node_indices.len());
    let mut mitre_set = BTreeSet::new();
    let mut owasp_set = BTreeSet::new();

    for (step_index, (&node_idx, shared_pivots)) in
        cand.node_indices.iter().zip(cand.edge_pivots).enumerate()
    {
        let node = &nodes[node_idx];
        let (sanitized_title, sanitized_evidence) =
            sanitized_cache[node_idx].get_or_insert_with(|| {
                (
                    sanitize_evidence_text(&node.signal.title),
                    sanitize_evidence_text(&node.signal.evidence_summary),
                )
            });
        if let Some(mitre) = node
            .signal
            .mitre_attack
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            mitre_set.insert(mitre.to_string());
        }
        for owasp in infer_owasp_categories(&node.signal) {
            owasp_set.insert(owasp);
        }

        steps.push(AttackPathStep {
            step_index,
            signal_id: node.signal.id.clone(),
            plane: node.signal.plane,
            category: node.signal.category.clone(),
            title: sanitized_title.clone(),
            severity: node.signal.severity,
            target_host: node.signal.target_host.clone(),
            endpoint_or_symbol: sanitize_evidence_text(&node.signal.endpoint_or_symbol),
            pivot_from_previous: shared_pivots,
            stage_label: stage_label_for(node.stage, node.signal.plane).to_string(),
            cwe: node.signal.cwe.clone(),
            mitre_attack: node.signal.mitre_attack.clone(),
            sanitized_evidence: sanitized_evidence.clone(),
        });
    }

    let first_title = steps.first().map_or("Discovery", |s| s.title.as_str());
    let last_title = steps.last().map_or("Impact", |s| s.title.as_str());
    let title = sanitize_evidence_text(&format!("{first_title} -> {last_title}"));

    let planes_desc: Vec<&str> = cand.planes_crossed.iter().map(|p| p.as_str()).collect();
    let step_summaries: Vec<String> = steps
        .iter()
        .map(|s| {
            if s.pivot_from_previous.is_empty() {
                format!("[{}] {}", s.plane.as_str(), s.title)
            } else {
                format!(
                    "[{}] {} (pivot: {})",
                    s.plane.as_str(),
                    s.title,
                    s.pivot_from_previous.join(", ")
                )
            }
        })
        .collect();
    let raw_summary = format!(
        "Cross-plane chain across [{}] (max severity: {}, score: {}): {}",
        planes_desc.join(" -> "),
        cand.max_severity.as_str(),
        cand.composite_score,
        step_summaries.join(" => ")
    );
    let summary = sanitize_evidence_text(&raw_summary);

    AttackPathChain {
        chain_id: cand.chain_id,
        title,
        composite_score: cand.composite_score,
        max_severity: cand.max_severity,
        planes_crossed: cand.planes_crossed,
        steps,
        mitre_techniques: mitre_set.into_iter().collect(),
        owasp_categories: owasp_set.into_iter().collect(),
        summary,
    }
}

fn infer_owasp_categories(signal: &PlaneSignal) -> Vec<String> {
    let haystack = format!(
        "{} {} {}",
        signal.category.to_ascii_lowercase(),
        signal.title.to_ascii_lowercase(),
        signal.cwe.as_deref().unwrap_or("").to_ascii_lowercase()
    );
    let mut out = Vec::new();
    if contains_any(&haystack, &["api1", "bola", "idor", "cwe-639"]) {
        out.push("API1:2023 Broken Object Level Authorization".to_string());
    }
    if contains_any(
        &haystack,
        &[
            "api2",
            "broken_auth",
            "credential",
            "hardcoded_secret",
            "secret",
            "jwt",
            "token",
            "cwe-287",
            "cwe-798",
        ],
    ) {
        out.push("API2:2023 Broken Authentication".to_string());
    }
    if contains_any(
        &haystack,
        &[
            "api3",
            "bopla",
            "mass_assignment",
            "mass assignment",
            "cwe-915",
            "cwe-213",
        ],
    ) {
        out.push("API3:2023 Broken Object Property Level Authorization".to_string());
    }
    if contains_any(&haystack, &["api4", "rate_limit", "cwe-770"]) {
        out.push("API4:2023 Unrestricted Resource Consumption".to_string());
    }
    if contains_any(
        &haystack,
        &[
            "api5",
            "bfla",
            "function_level",
            "admin_bypass",
            "cwe-285",
            "cwe-862",
            "cwe-863",
        ],
    ) {
        out.push("API5:2023 Broken Function Level Authorization".to_string());
    }
    if contains_any(&haystack, &["api7", "ssrf", "cwe-918"]) {
        out.push("API7:2023 Server Side Request Forgery".to_string());
    }
    if contains_any(&haystack, &["api8", "misconfig", "cors", "cwe-16"]) {
        out.push("API8:2023 Security Misconfiguration".to_string());
    }
    if contains_any(
        &haystack,
        &[
            "api9",
            "shadow_api",
            "hidden_endpoint",
            "hardcoded_endpoint",
            "hardcoded admin",
            "undocumented",
            "inventory",
        ],
    ) {
        out.push("API9:2023 Improper Inventory Management".to_string());
    }
    if contains_any(
        &haystack,
        &[
            "sqli",
            "xss",
            "command_injection",
            "rce",
            "cwe-89",
            "cwe-78",
            "cwe-79",
        ],
    ) {
        out.push("A03:2021 Injection".to_string());
    }
    out
}

fn compute_chain_id(step_ids: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for id in step_ids {
        hasher.update(id.as_bytes());
        hasher.update(b"\x1f");
    }
    let digest = hex::encode(hasher.finalize());
    format!("chain-{}", &digest[..12])
}

/// Normalize pivot keys extracted from a signal, filtering generic stop-words and bounding count.
fn extract_normalized_pivots(signal: &PlaneSignal) -> BTreeSet<String> {
    let mut specific = BTreeSet::new();
    let mut hosts = BTreeSet::new();

    if let Some(host) = normalize_host(&signal.target_host) {
        hosts.insert(format!("host:{host}"));
    }

    collect_pivots_from_raw(&signal.endpoint_or_symbol, &mut specific, &mut hosts);
    for raw in &signal.pivot_keys {
        collect_pivots_from_raw(raw, &mut specific, &mut hosts);
    }

    // Prioritize specific pivots (paths, symbols, credential labels) before broad host pivots.
    let mut combined = BTreeSet::new();
    for key in specific.into_iter().chain(hosts) {
        if combined.len() >= MAX_PIVOTS_PER_SIGNAL {
            break;
        }
        combined.insert(key);
    }
    combined
}

fn collect_pivots_from_raw(
    raw: &str,
    specific: &mut BTreeSet<String>,
    hosts: &mut BTreeSet<String>,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }

    // Never leak raw secret literals into pivot keys; fingerprint them safely instead.
    if looks_like_raw_secret(trimmed) {
        let mut hasher = Sha256::new();
        hasher.update(trimmed.as_bytes());
        let fp = hex::encode(hasher.finalize());
        specific.insert(format!("cred_fp:{}", &fp[..12]));
        return;
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        if let Ok(parsed) = url::Url::parse(trimmed) {
            if let Some(h) = parsed.host_str().and_then(normalize_host) {
                hosts.insert(format!("host:{h}"));
            }
            for path_pivot in normalize_api_path(parsed.path()) {
                specific.insert(path_pivot);
            }
        }
        return;
    }

    if trimmed.starts_with('/') {
        for path_pivot in normalize_api_path(trimmed) {
            specific.insert(path_pivot);
        }
        return;
    }

    let normalized = normalize_token_pivot(trimmed);
    if !normalized.is_empty() && !is_pivot_stop_word(&normalized) {
        specific.insert(normalized);
    }
}

fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host_part = authority.rsplit('@').next().unwrap_or(authority);
    let host_only = if host_part.starts_with('[') {
        host_part
            .split(']')
            .next()
            .map_or(host_part, |s| s.trim_start_matches('['))
    } else {
        host_part.split(':').next().unwrap_or(host_part)
    };
    let clean = host_only.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.len() < 3 || is_pivot_stop_word(&clean) {
        return None;
    }
    Some(clean)
}

fn normalize_api_path(raw_path: &str) -> Vec<String> {
    let without_query = raw_path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let segments: Vec<String> = without_query
        .split('/')
        .filter(|s| !s.is_empty())
        .map(normalize_path_segment)
        .collect();
    if segments.is_empty() {
        return Vec::new();
    }
    // Reject single generic segment paths like "/api" or "/id".
    if segments.len() == 1 && is_pivot_stop_word(&segments[0]) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let full = format!("path:/{}", segments.join("/"));
    out.push(full);

    // If the trailing segment is a parameterized ID, also emit the parent collection stem
    // so `/api/admin/users` (discovered statically) links cleanly to `/api/admin/users/42`.
    if segments.len() >= 2 && segments.last().is_some_and(|s| s == "{id}") {
        let stem = &segments[..segments.len() - 1];
        if !(stem.len() == 1 && is_pivot_stop_word(&stem[0])) {
            out.push(format!("path:/{}", stem.join("/")));
        }
    }
    out
}

fn normalize_path_segment(seg: &str) -> String {
    if seg.starts_with('{') && seg.ends_with('}') {
        return "{id}".to_string();
    }
    if seg.starts_with(':') && seg.len() > 1 {
        return "{id}".to_string();
    }
    if seg.chars().all(|c| c.is_ascii_digit()) {
        return "{id}".to_string();
    }
    if is_uuid_like(seg) || (seg.len() >= 16 && seg.chars().all(|c| c.is_ascii_hexdigit())) {
        return "{id}".to_string();
    }
    seg.to_string()
}

fn is_uuid_like(seg: &str) -> bool {
    let parts: Vec<&str> = seg.split('-').collect();
    parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn normalize_token_pivot(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':' | '/') {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if ch.is_whitespace() && !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.len() < 3 {
        return String::new();
    }
    trimmed
}

fn is_pivot_stop_word(token: &str) -> bool {
    matches!(
        token,
        "api"
            | "v1"
            | "v2"
            | "v3"
            | "id"
            | "{id}"
            | "http"
            | "https"
            | "true"
            | "false"
            | "null"
            | "none"
            | "default"
            | "index"
            | "root"
            | "data"
            | "test"
            | "app"
            | "web"
            | "get"
            | "post"
            | "put"
            | "delete"
            | "patch"
            | "head"
            | "options"
            | "json"
            | "xml"
            | "html"
            | "text"
            | "string"
            | "number"
            | "object"
            | "array"
            | "error"
            | "info"
            | "ok"
            | "status"
            | "result"
            | "response"
            | "request"
            | "body"
            | "header"
            | "headers"
            | "param"
            | "params"
            | "query"
            | "path"
            | "url"
            | "uri"
            | "host"
            | "unknown"
            | "generic"
            | "misc"
            | "other"
    )
}

fn looks_like_raw_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.starts_with("token ")
        || value.starts_with("AKIA")
        || value.starts_with("ASIA")
        || value.starts_with("ghp_")
        || value.starts_with("gho_")
        || value.starts_with("ghs_")
        || value.starts_with("github_pat_")
        || value.starts_with("xoxb-")
        || value.starts_with("xoxp-")
        || value.starts_with("sk_live_")
        || value.starts_with("sk_test_")
        || value.starts_with("sk-ant-")
        || value.starts_with("sk-proj-")
        || value.starts_with("sk-")
        || value.starts_with("AIza")
        || value.starts_with("ya29.")
        || value.contains("PRIVATE KEY-----")
    {
        return true;
    }
    if value.starts_with("eyJ") && value.matches('.').count() == 2 {
        return true;
    }
    if lower.contains('=') || lower.contains(':') {
        for &key in SENSITIVE_KV_KEYS {
            if let Some(pos) = lower.find(key) {
                let after = pos + key.len();
                if lower
                    .as_bytes()
                    .get(after)
                    .is_some_and(|&b| matches!(b, b'=' | b':'))
                {
                    return true;
                }
            }
        }
    }
    false
}

const SENSITIVE_KV_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "session_token",
    "private_key",
    "signing_key",
    "jwt",
    "token",
    "credential",
    "authorization",
    "x-api-key",
    "cookie",
    "set-cookie",
    "aws_secret_access_key",
];

/// Strip and redact credential literals, auth headers, JWTs, API keys, and PEM blocks from text.
#[must_use]
pub fn sanitize_evidence_text(input: &str) -> String {
    let without_pem = redact_pem_blocks(input);
    let without_url_creds = redact_url_credentials(&without_pem);
    let without_auth_schemes = redact_auth_schemes(&without_url_creds);
    let without_kv = redact_sensitive_key_values(&without_auth_schemes);
    redact_known_secret_tokens(&without_kv)
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        out.push_str("[REDACTED_PRIVATE_KEY]");
        let after_start = &rest[start..];
        if let Some(end_marker) = after_start.find("-----END ") {
            let tail = &after_start[end_marker..];
            if let Some(close_dashes) = tail[9..].find("-----") {
                rest = &tail[9 + close_dashes + 5..];
            } else {
                rest = "";
            }
        } else {
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];

        let boundary = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(rest.len());
        let authority = &rest[..boundary];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[boundary..];
    }
    out.push_str(rest);
    out
}

fn redact_auth_schemes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    let schemes: &[&str] = &["Bearer ", "Basic ", "Digest "];

    while i < bytes.len() {
        let mut matched = None;
        for &scheme in schemes {
            if i + scheme.len() <= bytes.len()
                && bytes[i..i + scheme.len()].eq_ignore_ascii_case(scheme.as_bytes())
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            {
                matched = Some(scheme);
                break;
            }
        }

        if let Some(scheme) = matched {
            out.push_str(&input[i..i + scheme.len()]);
            i += scheme.len();
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                out.push(bytes[i] as char);
                i += 1;
            }
            let start_tok = i;
            while i < bytes.len() && !is_secret_delimiter(bytes[i]) {
                i += 1;
            }
            if i > start_tok {
                out.push_str("[REDACTED]");
            }
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_sensitive_key_values(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let ident_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
            {
                i += 1;
            }
            let ident = &input[ident_start..i];
            out.push_str(ident);

            if is_sensitive_identifier(ident) {
                // Skip optional closing quote on JSON key name, whitespace, and `=` / `:` separator.
                let mut j = i;
                if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                    j += 1;
                }
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                    j += 1;
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    // Emit separator verbatim up to value start.
                    out.push_str(&input[i..j]);
                    i = j;

                    if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                        let quote = bytes[i];
                        out.push(quote as char);
                        i += 1;
                        while i < bytes.len() && bytes[i] != quote {
                            i += 1;
                        }
                        out.push_str("[REDACTED]");
                        if i < bytes.len() && bytes[i] == quote {
                            out.push(quote as char);
                            i += 1;
                        }
                    } else {
                        let val_start = i;
                        while i < bytes.len() && !is_secret_delimiter(bytes[i]) {
                            i += 1;
                        }
                        if i > val_start {
                            out.push_str("[REDACTED]");
                        }
                    }
                }
            }
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn is_sensitive_identifier(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    SENSITIVE_KV_KEYS.iter().any(|&key| {
        lower.strip_suffix(key).is_some_and(|prefix| {
            prefix.is_empty() || prefix.ends_with('_') || prefix.ends_with('-')
        })
    })
}

fn redact_known_secret_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while !rest.is_empty() {
        let token_len = rest
            .find(|c: char| !c.is_ascii() || is_secret_delimiter(c as u8) || matches!(c, '=' | ':'))
            .unwrap_or(rest.len());
        if token_len == 0 {
            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                rest = &rest[ch.len_utf8()..];
            } else {
                break;
            }
            continue;
        }
        let token = &rest[..token_len];
        if is_known_secret_literal(token) {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(token);
        }
        rest = &rest[token_len..];
    }

    out
}

fn is_known_secret_literal(token: &str) -> bool {
    if (token.starts_with("AKIA") || token.starts_with("ASIA")) && token.len() >= 16 {
        return true;
    }
    if (token.starts_with("ghp_")
        || token.starts_with("gho_")
        || token.starts_with("ghu_")
        || token.starts_with("ghs_")
        || token.starts_with("ghr_")
        || token.starts_with("github_pat_")
        || token.starts_with("xoxb-")
        || token.starts_with("xoxp-")
        || token.starts_with("xoxa-")
        || token.starts_with("xoxr-")
        || token.starts_with("sk_live_")
        || token.starts_with("sk_test_")
        || token.starts_with("rk_live_")
        || token.starts_with("sk-ant-")
        || token.starts_with("sk-proj-")
        || token.starts_with("AIza")
        || token.starts_with("ya29."))
        && token.len() >= 10
    {
        return true;
    }
    if token.starts_with("sk-") && token.len() >= 16 {
        return true;
    }
    token.starts_with("eyJ") && token.len() >= 20 && token.matches('.').count() == 2
}

fn is_secret_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b',' | b';' | b'"' | b'\'' | b')' | b'(' | b']' | b'[' | b'}' | b'{' | b'<' | b'>'
        )
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

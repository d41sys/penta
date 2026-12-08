//! Open-Suite-inspired workbench primitives:
//!
//! 1. **Hierarchical Target Site Map Tree** (`SiteMapTree`, `SiteMapOrigin`, `SiteMapNode`)
//!    with deterministic `(scheme, host, port)` ordering, TLS padlock & `ScopePolicy` tagging,
//!    resource classification, finding severity rollup, and strict CWE-400 depth/node/param bounds.
//! 2. **Unified Tool-Tagged Request Logger & Message Sink Router** (`ToolSource`, `SuiteLogger`,
//!    `MessageSinkRegistry`) with bounded FIFO eviction accounting, newest-first multi-predicate
//!    filtering, and typed backpressure errors instead of silent drops.
//! 3. **Bounded Multi-Surface Insertion Point Extractor** (`extract_insertion_points`)
//!    covering path segments, query names/values, non-hop-by-hop headers, cookies,
//!    form-urlencoded names/values, and iteratively parsed nested JSON objects/arrays with
//!    explicit depth, point, and body-size caps (zero recursion / stack-overflow safe).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use penta_core::{FindingRecord, PassiveAlertRecord, TrafficRecord, TrafficTool};
use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum hierarchical path depth tracked in [`SiteMapTree`].
pub const MAX_SITEMAP_DEPTH: usize = 32;

/// Maximum total path nodes allocated across a [`SiteMapTree`] (also caps unique origins).
pub const MAX_SITEMAP_NODES: usize = 10_000;

/// Maximum unique parameter names retained per [`SiteMapNode`] or origin root.
pub const MAX_PARAMS_PER_NODE: usize = 128;

/// Default bounded capacity of [`SuiteLogger`].
pub const DEFAULT_MAX_LOG_ENTRIES: usize = 10_000;

/// Maximum queued messages per sink in [`MessageSinkRegistry`].
pub const MAX_SINK_QUEUE: usize = 256;

/// Default maximum JSON nesting depth for [`extract_insertion_points`].
pub const DEFAULT_MAX_INSERTION_DEPTH: usize = 16;

/// Default maximum total insertion points extracted per exchange.
pub const DEFAULT_MAX_INSERTION_POINTS: usize = 256;

/// Default maximum request body size inspected for insertion points (512 KiB).
pub const DEFAULT_MAX_INSERTION_BODY_BYTES: usize = 512 * 1024;

/// Ordered severity level for workbench findings and Site Map rollups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Parse a severity label case-insensitively, defaulting unknown values to [`Severity::Info`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => Self::Critical,
            "high" => Self::High,
            "medium" | "med" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Info,
        }
    }

    /// Return the canonical lowercase string label for this severity.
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
}

/// Self-contained HTTP exchange model used across Site Map, Logger, Sinks, and Insertion Points.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpExchange {
    pub id: Option<String>,
    pub timestamp_ms: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    /// Request target path with optional `?query` (e.g. `/api/v1/users?role=admin`).
    pub path: String,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub request_body: Vec<u8>,
    pub status_code: Option<u16>,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub response_body: Vec<u8>,
    #[serde(default)]
    pub duration_ms: u64,
}

impl HttpExchange {
    /// Convert a persisted `penta_core::TrafficRecord` (plus optional decoded/raw bodies) into
    /// an [`HttpExchange`].
    #[must_use]
    pub fn from_traffic_record(
        record: &TrafficRecord,
        is_https: bool,
        request_body: Vec<u8>,
        response_body: Vec<u8>,
    ) -> Self {
        let scheme = if is_https { "https" } else { "http" }.to_string();
        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = split_host_and_port(&record.host, default_port);
        let request_headers =
            serde_json::from_str::<BTreeMap<String, String>>(&record.request_headers_json)
                .unwrap_or_default();
        let response_headers =
            serde_json::from_str::<BTreeMap<String, String>>(&record.response_headers_json)
                .unwrap_or_default();
        Self {
            id: Some(record.id.to_string()),
            timestamp_ms: record.timestamp_ms,
            scheme,
            host,
            port,
            method: record.method.clone(),
            path: record.path.clone(),
            request_headers,
            request_body,
            status_code: Some(record.status_code),
            response_headers,
            response_body,
            duration_ms: 0,
        }
    }

    /// Deterministic `(scheme, host, port)` origin tuple with lowercased scheme and host.
    #[must_use]
    pub fn origin_key(&self) -> (String, String, u16) {
        (
            normalize_scheme(&self.scheme),
            normalize_host(&self.host),
            self.port,
        )
    }
}

/// Finding summary linked into a [`SiteMapTree`] origin and path hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMapFindingSummary {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub exchange_id: Option<String>,
}

impl SiteMapFindingSummary {
    /// Build a [`SiteMapFindingSummary`] from a persisted `FindingRecord` and its anchor exchange.
    #[must_use]
    pub fn from_finding_record(finding: &FindingRecord, exchange: &HttpExchange) -> Self {
        Self {
            id: finding.id.clone(),
            title: finding.title.clone(),
            severity: Severity::parse(&finding.severity),
            scheme: exchange.scheme.clone(),
            host: exchange.host.clone(),
            port: exchange.port,
            path: exchange.path.clone(),
            exchange_id: finding
                .traffic_id
                .map(|id| id.to_string())
                .or_else(|| exchange.id.clone()),
        }
    }

    /// Build a [`SiteMapFindingSummary`] from a `PassiveAlertRecord`.
    #[must_use]
    pub fn from_passive_alert(alert: &PassiveAlertRecord, is_https: bool) -> Self {
        let scheme = if is_https { "https" } else { "http" }.to_string();
        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = split_host_and_port(&alert.host, default_port);
        Self {
            id: format!("passive-{}", alert.id),
            title: alert.title.clone(),
            severity: Severity::parse(&alert.severity),
            scheme,
            host,
            port,
            path: alert.path.clone(),
            exchange_id: alert.traffic_id.map(|id| id.to_string()),
        }
    }
}

// ============================================================================
// 1. Hierarchical Target Site Map Tree
// ============================================================================

/// High-level resource classification attached to Site Map nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    ApiJson,
    JavaScript,
    Html,
    WebSocket,
    StaticAsset,
    Other,
}

/// Hierarchical path-segment node inside a [`SiteMapOrigin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMapNode {
    pub segment: String,
    pub full_path: String,
    pub methods: BTreeSet<String>,
    pub status_codes: BTreeSet<u16>,
    pub params: BTreeSet<String>,
    pub request_count: u64,
    pub finding_count: usize,
    pub max_severity: Option<Severity>,
    pub resource_kind: ResourceKind,
    pub children: BTreeMap<String, SiteMapNode>,
}

impl SiteMapNode {
    fn new(segment: String, full_path: String) -> Self {
        Self {
            segment,
            full_path,
            methods: BTreeSet::new(),
            status_codes: BTreeSet::new(),
            params: BTreeSet::new(),
            request_count: 0,
            finding_count: 0,
            max_severity: None,
            resource_kind: ResourceKind::Other,
            children: BTreeMap::new(),
        }
    }

    fn merge_resource_kind(&mut self, observed: ResourceKind) {
        if self.resource_kind == ResourceKind::Other && observed != ResourceKind::Other {
            self.resource_kind = observed;
        } else if observed == ResourceKind::WebSocket {
            self.resource_kind = ResourceKind::WebSocket;
        }
    }

    fn record_finding(&mut self, severity: Severity) {
        self.finding_count = self.finding_count.saturating_add(1);
        self.max_severity = Some(match self.max_severity {
            Some(prev) => prev.max(severity),
            None => severity,
        });
    }
}

/// Top-level origin node keyed by `(scheme, host, port)` in [`SiteMapTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMapOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub tls_padlock: bool,
    pub in_scope: bool,
    pub total_requests: u64,
    pub finding_count: usize,
    pub max_severity: Option<Severity>,
    pub methods: BTreeSet<String>,
    pub status_codes: BTreeSet<u16>,
    pub params: BTreeSet<String>,
    pub resource_kind: ResourceKind,
    pub children: BTreeMap<String, SiteMapNode>,
}

impl SiteMapOrigin {
    fn new(scheme: String, host: String, port: u16, in_scope: bool) -> Self {
        let tls_padlock = is_tls_scheme(&scheme);
        Self {
            scheme,
            host,
            port,
            tls_padlock,
            in_scope,
            total_requests: 0,
            finding_count: 0,
            max_severity: None,
            methods: BTreeSet::new(),
            status_codes: BTreeSet::new(),
            params: BTreeSet::new(),
            resource_kind: ResourceKind::Other,
            children: BTreeMap::new(),
        }
    }

    /// Look up a descendant [`SiteMapNode`] by path (query/fragment ignored; normalized).
    #[must_use]
    pub fn find_node(&self, raw_path: &str) -> Option<&SiteMapNode> {
        let segments = normalize_path_segments(raw_path);
        let mut iter = segments.iter();
        let first = iter.next()?;
        let mut current = self.children.get(first)?;
        for seg in iter {
            current = current.children.get(seg)?;
        }
        Some(current)
    }

    fn merge_resource_kind(&mut self, observed: ResourceKind) {
        if self.resource_kind == ResourceKind::Other && observed != ResourceKind::Other {
            self.resource_kind = observed;
        } else if observed == ResourceKind::WebSocket {
            self.resource_kind = ResourceKind::WebSocket;
        }
    }

    fn record_finding(&mut self, severity: Severity) {
        self.finding_count = self.finding_count.saturating_add(1);
        self.max_severity = Some(match self.max_severity {
            Some(prev) => prev.max(severity),
            None => severity,
        });
    }
}

/// Deterministic, DoS-bounded hierarchical Target Site Map tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMapTree {
    origins: BTreeMap<(String, String, u16), SiteMapOrigin>,
    total_nodes: usize,
    truncated_count: u64,
    max_depth: usize,
    max_nodes: usize,
    max_params_per_node: usize,
}

impl Default for SiteMapTree {
    fn default() -> Self {
        Self::new()
    }
}

impl SiteMapTree {
    /// Create an empty [`SiteMapTree`] with default DoS bounds
    /// (`MAX_SITEMAP_DEPTH`, `MAX_SITEMAP_NODES`, `MAX_PARAMS_PER_NODE`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(MAX_SITEMAP_DEPTH, MAX_SITEMAP_NODES, MAX_PARAMS_PER_NODE)
    }

    /// Create an empty [`SiteMapTree`] with explicit saturation bounds (each clamped `>= 1`).
    #[must_use]
    pub fn with_limits(max_depth: usize, max_nodes: usize, max_params_per_node: usize) -> Self {
        Self {
            origins: BTreeMap::new(),
            total_nodes: 0,
            truncated_count: 0,
            max_depth: max_depth.max(1),
            max_nodes: max_nodes.max(1),
            max_params_per_node: max_params_per_node.max(1),
        }
    }

    /// Build a [`SiteMapTree`] from exchanges and linked finding summaries evaluated against `policy`.
    #[must_use]
    pub fn build(
        exchanges: &[HttpExchange],
        findings: &[SiteMapFindingSummary],
        policy: &ScopePolicy,
    ) -> Self {
        let mut tree = Self::new();
        for exchange in exchanges {
            tree.ingest_exchange(exchange, policy);
        }
        for finding in findings {
            tree.ingest_finding(finding, policy);
        }
        tree
    }

    /// Ingest one [`HttpExchange`] into the tree, updating origin and hierarchical path metadata.
    pub fn ingest_exchange(&mut self, exchange: &HttpExchange, policy: &ScopePolicy) {
        let (scheme, host, port) = exchange.origin_key();
        let in_scope = evaluate_origin_in_scope(policy, &host, port);
        let key = (scheme.clone(), host.clone(), port);

        if !self.origins.contains_key(&key) {
            if self.origins.len() >= self.max_nodes {
                self.truncated_count = self.truncated_count.saturating_add(1);
                return;
            }
            self.origins.insert(
                key.clone(),
                SiteMapOrigin::new(scheme, host, port, in_scope),
            );
        }

        let segments = normalize_path_segments(&exchange.path);
        let resource_kind = classify_resource_kind(exchange, &segments);
        let discovered_params = discover_exchange_param_names(exchange, self.max_params_per_node);
        let method = exchange.method.trim().to_ascii_uppercase();
        let status_code = exchange.status_code;

        let Some(origin) = self.origins.get_mut(&key) else {
            return;
        };
        origin.total_requests = origin.total_requests.saturating_add(1);

        if segments.is_empty() {
            if !method.is_empty() {
                origin.methods.insert(method);
            }
            if let Some(code) = status_code {
                origin.status_codes.insert(code);
            }
            origin.merge_resource_kind(resource_kind);
            insert_params_bounded(
                &mut origin.params,
                discovered_params,
                self.max_params_per_node,
                &mut self.truncated_count,
            );
            return;
        }

        let effective_len = if segments.len() > self.max_depth {
            self.truncated_count = self.truncated_count.saturating_add(1);
            self.max_depth
        } else {
            segments.len()
        };

        let mut current_map = &mut origin.children;
        let mut full_path = String::new();
        let mut target_node: Option<&mut SiteMapNode> = None;

        for (idx, seg) in segments.iter().take(effective_len).enumerate() {
            full_path.push('/');
            full_path.push_str(seg);

            if !current_map.contains_key(seg) {
                if self.total_nodes >= self.max_nodes {
                    self.truncated_count = self.truncated_count.saturating_add(1);
                    break;
                }
                current_map.insert(
                    seg.clone(),
                    SiteMapNode::new(seg.clone(), full_path.clone()),
                );
                self.total_nodes += 1;
            }

            let Some(node_ref) = current_map.get_mut(seg) else {
                break;
            };
            if idx + 1 == effective_len {
                target_node = Some(node_ref);
                break;
            }
            let next_seg = &segments[idx + 1];
            if !node_ref.children.contains_key(next_seg) && self.total_nodes >= self.max_nodes {
                self.truncated_count = self.truncated_count.saturating_add(1);
                target_node = Some(node_ref);
                break;
            }
            current_map = &mut node_ref.children;
        }

        if let Some(leaf) = target_node {
            leaf.request_count = leaf.request_count.saturating_add(1);
            if !method.is_empty() {
                leaf.methods.insert(method);
            }
            if let Some(code) = status_code {
                leaf.status_codes.insert(code);
            }
            leaf.merge_resource_kind(resource_kind);
            insert_params_bounded(
                &mut leaf.params,
                discovered_params,
                self.max_params_per_node,
                &mut self.truncated_count,
            );
        }
    }

    /// Link a [`SiteMapFindingSummary`] into the matching origin and roll up finding count and
    /// max severity along every ancestor segment down to the target node.
    pub fn ingest_finding(&mut self, finding: &SiteMapFindingSummary, policy: &ScopePolicy) {
        let scheme = normalize_scheme(&finding.scheme);
        let host = normalize_host(&finding.host);
        let port = finding.port;
        let in_scope = evaluate_origin_in_scope(policy, &host, port);
        let key = (scheme.clone(), host.clone(), port);

        if !self.origins.contains_key(&key) {
            if self.origins.len() >= self.max_nodes {
                self.truncated_count = self.truncated_count.saturating_add(1);
                return;
            }
            self.origins.insert(
                key.clone(),
                SiteMapOrigin::new(scheme, host, port, in_scope),
            );
        }

        let Some(origin) = self.origins.get_mut(&key) else {
            return;
        };
        origin.record_finding(finding.severity);

        let segments = normalize_path_segments(&finding.path);
        if segments.is_empty() {
            return;
        }

        let effective_len = if segments.len() > self.max_depth {
            self.truncated_count = self.truncated_count.saturating_add(1);
            self.max_depth
        } else {
            segments.len()
        };

        let mut current_map = &mut origin.children;
        let mut full_path = String::new();
        for seg in segments.iter().take(effective_len) {
            full_path.push('/');
            full_path.push_str(seg);
            if !current_map.contains_key(seg) {
                if self.total_nodes >= self.max_nodes {
                    self.truncated_count = self.truncated_count.saturating_add(1);
                    break;
                }
                current_map.insert(
                    seg.clone(),
                    SiteMapNode::new(seg.clone(), full_path.clone()),
                );
                self.total_nodes += 1;
            }
            let Some(node) = current_map.get_mut(seg) else {
                break;
            };
            node.record_finding(finding.severity);
            current_map = &mut node.children;
        }
    }

    /// Return all in-scope origins in deterministic `(scheme, host, port)` order.
    #[must_use]
    pub fn in_scope_origins(&self) -> Vec<&SiteMapOrigin> {
        self.origins.values().filter(|o| o.in_scope).collect()
    }

    /// Return all origins (in-scope and out-of-scope) in deterministic `(scheme, host, port)` order.
    #[must_use]
    pub fn all_origins(&self) -> Vec<&SiteMapOrigin> {
        self.origins.values().collect()
    }

    /// Direct read access to the underlying deterministic origin map.
    #[must_use]
    pub fn origins(&self) -> &BTreeMap<(String, String, u16), SiteMapOrigin> {
        &self.origins
    }

    /// Total number of allocated [`SiteMapNode`] path nodes across all origins.
    #[must_use]
    pub const fn total_nodes(&self) -> usize {
        self.total_nodes
    }

    /// Number of depth, node-cap, or parameter-cap truncation events encountered.
    #[must_use]
    pub const fn truncated_count(&self) -> u64 {
        self.truncated_count
    }
}

fn insert_params_bounded(
    dest: &mut BTreeSet<String>,
    candidates: BTreeSet<String>,
    max_params: usize,
    truncated_count: &mut u64,
) {
    for param in candidates {
        if dest.contains(&param) {
            continue;
        }
        if dest.len() >= max_params {
            *truncated_count = truncated_count.saturating_add(1);
            continue;
        }
        dest.insert(param);
    }
}

fn discover_exchange_param_names(exchange: &HttpExchange, max_params: usize) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let capture_cap = max_params.saturating_add(1);

    if let Some(query) = extract_query_string(&exchange.path) {
        for (k, _) in url::form_urlencoded::parse(query.as_bytes()) {
            if !k.is_empty() {
                names.insert(k.into_owned());
                if names.len() >= capture_cap {
                    return names;
                }
            }
        }
    }

    if exchange.request_body.is_empty()
        || exchange.request_body.len() > DEFAULT_MAX_INSERTION_BODY_BYTES
    {
        return names;
    }

    if let Some(media_type) = request_media_type(&exchange.request_headers) {
        if media_type == "application/x-www-form-urlencoded" {
            if let Ok(body_str) = std::str::from_utf8(&exchange.request_body) {
                for (k, _) in url::form_urlencoded::parse(body_str.as_bytes()) {
                    if !k.is_empty() {
                        names.insert(k.into_owned());
                        if names.len() >= capture_cap {
                            return names;
                        }
                    }
                }
            }
        } else if is_json_media_type(&media_type)
            && let Ok((root, _)) =
                parse_json_bounded(&exchange.request_body, DEFAULT_MAX_INSERTION_DEPTH)
        {
            collect_json_param_names(&root, &mut names, capture_cap);
        }
    }

    names
}

fn collect_json_param_names(root: &JsonNode, out: &mut BTreeSet<String>, limit: usize) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if out.len() >= limit {
            break;
        }
        match node {
            JsonNode::Object(map) => {
                for (k, v) in map.iter().rev() {
                    if !k.is_empty() {
                        out.insert(k.clone());
                        if out.len() >= limit {
                            break;
                        }
                    }
                    stack.push(v);
                }
            }
            JsonNode::Array(items) => {
                for item in items.iter().rev() {
                    stack.push(item);
                }
            }
            JsonNode::String(_) | JsonNode::Primitive(_) | JsonNode::Truncated => {}
        }
    }
}

fn classify_resource_kind(exchange: &HttpExchange, segments: &[String]) -> ResourceKind {
    let scheme = normalize_scheme(&exchange.scheme);
    if matches!(scheme.as_str(), "ws" | "wss")
        || exchange.status_code == Some(101)
        || header_ci(&exchange.request_headers, "upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        || header_ci(&exchange.response_headers, "upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
    {
        return ResourceKind::WebSocket;
    }

    if let Some(ct) = header_ci(&exchange.response_headers, "content-type") {
        let media = extract_media_type(ct);
        if is_json_media_type(&media) {
            return ResourceKind::ApiJson;
        }
        if media.contains("javascript") || media.contains("ecmascript") {
            return ResourceKind::JavaScript;
        }
        if media == "text/html" || media == "application/xhtml+xml" {
            return ResourceKind::Html;
        }
        if media.starts_with("image/")
            || media.starts_with("font/")
            || media.starts_with("audio/")
            || media.starts_with("video/")
            || media == "text/css"
            || media == "application/wasm"
            || media == "application/pdf"
        {
            return ResourceKind::StaticAsset;
        }
    }

    if let Some(last) = segments.last()
        && let Some((_, ext)) = last.rsplit_once('.')
    {
        match ext.to_ascii_lowercase().as_str() {
            "json" => return ResourceKind::ApiJson,
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => return ResourceKind::JavaScript,
            "html" | "htm" | "xhtml" => return ResourceKind::Html,
            "css" | "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico" | "webp" | "woff" | "woff2"
            | "ttf" | "eot" | "otf" | "map" | "mp4" | "webm" | "wasm" | "pdf" => {
                return ResourceKind::StaticAsset;
            }
            _ => {}
        }
    }

    if request_media_type(&exchange.request_headers).is_some_and(|m| is_json_media_type(&m)) {
        return ResourceKind::ApiJson;
    }

    ResourceKind::Other
}

// ============================================================================
// 2. Unified Tool-Tagged Request Logger & Message Sink Router
// ============================================================================

/// Originating workbench tool that produced a logged request or sink dispatch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSource {
    Proxy,
    Repeater,
    Intruder,
    Scanner,
    Crawler,
    Agent,
    Race,
    Discovery,
    Sequencer,
    Authz,
    Plugin(String),
}

impl ToolSource {
    /// The history tool column for traffic this tool sends.
    #[must_use]
    pub const fn traffic_tool(&self) -> TrafficTool {
        match self {
            Self::Proxy => TrafficTool::Proxy,
            Self::Repeater => TrafficTool::Repeater,
            Self::Intruder => TrafficTool::Intruder,
            Self::Scanner => TrafficTool::Scanner,
            Self::Crawler => TrafficTool::Crawler,
            Self::Agent => TrafficTool::Agent,
            Self::Discovery => TrafficTool::Discovery,
            Self::Sequencer => TrafficTool::Sequencer,
            Self::Authz => TrafficTool::Authz,
            Self::Race | Self::Plugin(_) => TrafficTool::Unknown,
        }
    }

    /// Human-readable lowercase tool label for filtering and display.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Proxy => "proxy",
            Self::Repeater => "repeater",
            Self::Intruder => "intruder",
            Self::Scanner => "scanner",
            Self::Crawler => "crawler",
            Self::Agent => "agent",
            Self::Race => "race",
            Self::Discovery => "discovery",
            Self::Sequencer => "sequencer",
            Self::Authz => "authz",
            Self::Plugin(name) => name.as_str(),
        }
    }
}

/// Single request/response record stored in [`SuiteLogger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteLogEntry {
    pub id: u64,
    pub timestamp_ms: i64,
    pub tool: ToolSource,
    pub in_scope: bool,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub status_code: Option<u16>,
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub duration_ms: u64,
    pub exchange_id: Option<String>,
    pub note: Option<String>,
}

/// Multi-predicate filter for querying [`SuiteLogger`] in newest-first order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteLogFilter {
    pub tool: Option<ToolSource>,
    pub in_scope_only: bool,
    pub host: Option<String>,
    pub method: Option<String>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
    pub search: Option<String>,
}

/// Bounded FIFO tool-tagged request logger with explicit eviction accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteLogger {
    entries: VecDeque<SuiteLogEntry>,
    max_entries: usize,
    next_id: u64,
    evicted_count: u64,
}

impl Default for SuiteLogger {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_LOG_ENTRIES)
    }
}

impl SuiteLogger {
    /// Create a bounded logger retaining at most `max_entries` rows (clamped `>= 1`).
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        let bounded = max_entries.max(1);
        Self {
            entries: VecDeque::new(),
            max_entries: bounded,
            next_id: 1,
            evicted_count: 0,
        }
    }

    /// Record an [`HttpExchange`] tagged with `tool` and evaluated against `policy`.
    pub fn record_exchange(
        &mut self,
        tool: ToolSource,
        exchange: &HttpExchange,
        policy: &ScopePolicy,
        note: Option<String>,
    ) -> u64 {
        let (scheme, host, port) = exchange.origin_key();
        let in_scope = evaluate_origin_in_scope(policy, &host, port);
        let entry = SuiteLogEntry {
            id: 0,
            timestamp_ms: exchange.timestamp_ms,
            tool,
            in_scope,
            scheme,
            host,
            port,
            method: exchange.method.trim().to_ascii_uppercase(),
            path: exchange.path.clone(),
            status_code: exchange.status_code,
            request_bytes: exchange.request_body.len(),
            response_bytes: exchange.response_body.len(),
            duration_ms: exchange.duration_ms,
            exchange_id: exchange.id.clone(),
            note,
        };
        self.record_entry(entry)
    }

    /// Append a pre-constructed [`SuiteLogEntry`], assigning the next sequential ID and enforcing
    /// FIFO ring capacity.
    pub fn record_entry(&mut self, mut entry: SuiteLogEntry) -> u64 {
        let assigned_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        entry.id = assigned_id;

        while self.entries.len() >= self.max_entries {
            self.entries.pop_front();
            self.evicted_count = self.evicted_count.saturating_add(1);
        }
        self.entries.push_back(entry);
        assigned_id
    }

    /// Filter logged entries across all active predicates, returning matches **newest-first**.
    #[must_use]
    pub fn filter(&self, filter: &SuiteLogFilter) -> Vec<&SuiteLogEntry> {
        let host_needle = filter
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let method_needle = filter
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let search_needle = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        self.entries
            .iter()
            .rev()
            .filter(|entry| {
                if let Some(ref tool) = filter.tool
                    && &entry.tool != tool
                {
                    return false;
                }
                if filter.in_scope_only && !entry.in_scope {
                    return false;
                }
                if let Some(ref host_q) = host_needle
                    && !entry.host.to_ascii_lowercase().contains(host_q)
                {
                    return false;
                }
                if let Some(method_q) = method_needle
                    && !entry.method.eq_ignore_ascii_case(method_q)
                {
                    return false;
                }
                if let Some(min_status) = filter.status_min
                    && !entry.status_code.is_some_and(|code| code >= min_status)
                {
                    return false;
                }
                if let Some(max_status) = filter.status_max
                    && !entry.status_code.is_some_and(|code| code <= max_status)
                {
                    return false;
                }
                if let Some(ref q) = search_needle {
                    let matched = entry.host.to_ascii_lowercase().contains(q)
                        || entry.path.to_ascii_lowercase().contains(q)
                        || entry.method.to_ascii_lowercase().contains(q)
                        || entry.scheme.to_ascii_lowercase().contains(q)
                        || entry.tool.label().to_ascii_lowercase().contains(q)
                        || entry
                            .exchange_id
                            .as_deref()
                            .is_some_and(|id| id.to_ascii_lowercase().contains(q))
                        || entry
                            .note
                            .as_deref()
                            .is_some_and(|n| n.to_ascii_lowercase().contains(q));
                    if !matched {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    /// Return all currently retained entries in newest-first order.
    #[must_use]
    pub fn entries_newest_first(&self) -> Vec<&SuiteLogEntry> {
        self.entries.iter().rev().collect()
    }

    /// Number of entries currently retained in the ring buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the logger currently holds zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Configured maximum capacity of the logger ring buffer.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Total number of oldest entries evicted due to ring-buffer saturation.
    #[must_use]
    pub const fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    /// Remove all retained entries (preserving sequential IDs and cumulative `evicted_count`).
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Registered workbench message sink metadata (models Open Suite `registerSink`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkDescriptor {
    pub name: String,
    pub single_item: bool,
}

/// Payload envelope routed between workbench tools via [`MessageSinkRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkMessage {
    pub source_tool: ToolSource,
    pub exchange: HttpExchange,
    pub note: Option<String>,
    pub dispatched_at_ms: i64,
}

/// Typed dispatch errors returned by [`MessageSinkRegistry`] instead of silent drops.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SinkDispatchError {
    #[error("unknown message sink '{0}'")]
    UnknownSink(String),
    #[error("message sink '{sink}' queue is full (capacity {capacity})")]
    QueueFull { sink: String, capacity: usize },
    #[error("message sink '{sink}' accepts single items only (attempted batch of {attempted})")]
    SingleItemOnly { sink: String, attempted: usize },
    #[error("sink name must be non-empty")]
    InvalidSinkName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RegisteredSink {
    descriptor: SinkDescriptor,
    queue: VecDeque<SinkMessage>,
    dropped_count: u64,
}

/// Deterministic workbench message sink router (`registerSink` / `sendTo` / `drain`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSinkRegistry {
    sinks: BTreeMap<String, RegisteredSink>,
    dropped_count: u64,
}

impl MessageSinkRegistry {
    /// Create an empty registry with no pre-registered sinks.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a registry pre-populated with Open Suite built-in workbench sinks:
    /// `"repeater"`, `"intruder"`, `"comparer"` (`single_item = true`), `"decoder"`, and `"sequencer"`.
    #[must_use]
    pub fn with_builtin_sinks() -> Self {
        let mut registry = Self::new();
        for (name, single_item) in [
            ("repeater", false),
            ("intruder", false),
            ("comparer", true),
            ("decoder", false),
            ("sequencer", false),
        ] {
            let _ = registry.register_sink(SinkDescriptor {
                name: name.to_string(),
                single_item,
            });
        }
        registry
    }

    /// Register a new sink (or update an existing sink's descriptor while preserving queued items).
    pub fn register_sink(
        &mut self,
        mut descriptor: SinkDescriptor,
    ) -> Result<(), SinkDispatchError> {
        let normalized = descriptor.name.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(SinkDispatchError::InvalidSinkName);
        }
        descriptor.name = normalized.clone();

        if let Some(existing) = self.sinks.get_mut(&normalized) {
            existing.descriptor = descriptor;
        } else {
            self.sinks.insert(
                normalized,
                RegisteredSink {
                    descriptor,
                    queue: VecDeque::new(),
                    dropped_count: 0,
                },
            );
        }
        Ok(())
    }

    /// Look up a sink descriptor by name (case-insensitive).
    #[must_use]
    pub fn descriptor(&self, sink_name: &str) -> Option<&SinkDescriptor> {
        let key = sink_name.trim().to_ascii_lowercase();
        self.sinks.get(&key).map(|s| &s.descriptor)
    }

    /// List all registered sink descriptors in deterministic alphabetical order.
    #[must_use]
    pub fn list_sinks(&self) -> Vec<&SinkDescriptor> {
        self.sinks.values().map(|s| &s.descriptor).collect()
    }

    /// Enqueue one [`SinkMessage`] onto `sink_name`.
    ///
    /// Returns [`SinkDispatchError::UnknownSink`] if unregistered, or
    /// [`SinkDispatchError::QueueFull`] (while incrementing `dropped_count`) when the sink has
    /// reached [`MAX_SINK_QUEUE`].
    pub fn send_to(
        &mut self,
        sink_name: &str,
        message: SinkMessage,
    ) -> Result<(), SinkDispatchError> {
        let key = sink_name.trim().to_ascii_lowercase();
        let Some(sink) = self.sinks.get_mut(&key) else {
            return Err(SinkDispatchError::UnknownSink(sink_name.to_string()));
        };
        if sink.queue.len() >= MAX_SINK_QUEUE {
            sink.dropped_count = sink.dropped_count.saturating_add(1);
            self.dropped_count = self.dropped_count.saturating_add(1);
            return Err(SinkDispatchError::QueueFull {
                sink: key,
                capacity: MAX_SINK_QUEUE,
            });
        }
        sink.queue.push_back(message);
        Ok(())
    }

    /// Enqueue a batch of messages onto `sink_name`, rejecting multi-item batches for sinks with
    /// `single_item == true`.
    pub fn send_batch_to(
        &mut self,
        sink_name: &str,
        messages: Vec<SinkMessage>,
    ) -> Result<usize, SinkDispatchError> {
        let key = sink_name.trim().to_ascii_lowercase();
        let Some(sink) = self.sinks.get(&key) else {
            return Err(SinkDispatchError::UnknownSink(sink_name.to_string()));
        };
        if sink.descriptor.single_item && messages.len() > 1 {
            return Err(SinkDispatchError::SingleItemOnly {
                sink: key,
                attempted: messages.len(),
            });
        }
        let mut sent = 0;
        for msg in messages {
            self.send_to(&key, msg)?;
            sent += 1;
        }
        Ok(sent)
    }

    /// Drain all queued messages for `sink_name` in FIFO order.
    pub fn drain(&mut self, sink_name: &str) -> Result<Vec<SinkMessage>, SinkDispatchError> {
        let key = sink_name.trim().to_ascii_lowercase();
        let Some(sink) = self.sinks.get_mut(&key) else {
            return Err(SinkDispatchError::UnknownSink(sink_name.to_string()));
        };
        Ok(sink.queue.drain(..).collect())
    }

    /// Return the current queue length for `sink_name`, or `None` if unregistered.
    #[must_use]
    pub fn pending_count(&self, sink_name: &str) -> Option<usize> {
        let key = sink_name.trim().to_ascii_lowercase();
        self.sinks.get(&key).map(|s| s.queue.len())
    }

    /// Cumulative messages rejected across all sinks due to [`MAX_SINK_QUEUE`] overflow.
    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    /// Cumulative messages rejected for a specific sink due to [`MAX_SINK_QUEUE`] overflow.
    #[must_use]
    pub fn sink_dropped_count(&self, sink_name: &str) -> Option<u64> {
        let key = sink_name.trim().to_ascii_lowercase();
        self.sinks.get(&key).map(|s| s.dropped_count)
    }
}

// ============================================================================
// 3. Bounded Multi-Surface Insertion Point Extractor
// ============================================================================

/// Surface kind of an extracted HTTP request insertion point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsertionPointKind {
    PathSegment,
    QueryParamName,
    QueryParamValue,
    HeaderValue,
    CookieValue,
    FormParamName,
    FormParamValue,
    JsonKey,
    JsonStringValue,
    JsonPrimitiveValue,
    JsonArrayElement,
}

/// Bounds and surface toggles controlling [`extract_insertion_points`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsertionPointConfig {
    pub max_depth: usize,
    pub max_points: usize,
    pub max_body_bytes: usize,
    pub include_param_names: bool,
    pub include_headers: bool,
    pub include_cookies: bool,
}

impl Default for InsertionPointConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_INSERTION_DEPTH,
            max_points: DEFAULT_MAX_INSERTION_POINTS,
            max_body_bytes: DEFAULT_MAX_INSERTION_BODY_BYTES,
            include_param_names: true,
            include_headers: true,
            include_cookies: true,
        }
    }
}

/// Single deterministic parameter/surface location extracted from an [`HttpExchange`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsertionPoint {
    pub kind: InsertionPointKind,
    pub location: String,
    pub original_value: String,
}

/// Extraction outcome with explicit truncation indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionReport {
    pub points: Vec<InsertionPoint>,
    pub truncated: bool,
}

const SKIPPED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "cookie",
];

/// Extract deterministic, bounded insertion points across path segments, query parameters,
/// non-hop-by-hop headers, cookies, form bodies, and nested JSON bodies.
///
/// Uses a non-recursive bounded JSON parser so deeply nested payloads (e.g. 10,000+ levels)
/// never risk stack overflow and saturate cleanly with `truncated = true`.
#[must_use]
pub fn extract_insertion_points(
    exchange: &HttpExchange,
    config: &InsertionPointConfig,
) -> ExtractionReport {
    let mut points = Vec::new();
    let mut truncated = false;

    // 1. Path segments
    let segments = normalize_path_segments(&exchange.path);
    for (idx, seg) in segments.iter().enumerate() {
        if !push_point(
            &mut points,
            config.max_points,
            &mut truncated,
            InsertionPoint {
                kind: InsertionPointKind::PathSegment,
                location: format!("path[{idx}]"),
                original_value: seg.clone(),
            },
        ) {
            return ExtractionReport { points, truncated };
        }
    }

    // 2. Query parameter names & values
    if let Some(query) = extract_query_string(&exchange.path) {
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            let name_owned = name.into_owned();
            let value_owned = value.into_owned();
            if name_owned.is_empty() && value_owned.is_empty() {
                continue;
            }
            let loc = format!("query.{name_owned}");
            if config.include_param_names
                && !push_point(
                    &mut points,
                    config.max_points,
                    &mut truncated,
                    InsertionPoint {
                        kind: InsertionPointKind::QueryParamName,
                        location: loc.clone(),
                        original_value: name_owned,
                    },
                )
            {
                return ExtractionReport { points, truncated };
            }
            if !push_point(
                &mut points,
                config.max_points,
                &mut truncated,
                InsertionPoint {
                    kind: InsertionPointKind::QueryParamValue,
                    location: loc,
                    original_value: value_owned,
                },
            ) {
                return ExtractionReport { points, truncated };
            }
        }
    }

    // 3. Headers (excluding hop-by-hop / framing headers and Cookie)
    if config.include_headers {
        for (name, value) in &exchange.request_headers {
            let lower = name.trim().to_ascii_lowercase();
            if lower.is_empty() || SKIPPED_HEADERS.contains(&lower.as_str()) {
                continue;
            }
            if !push_point(
                &mut points,
                config.max_points,
                &mut truncated,
                InsertionPoint {
                    kind: InsertionPointKind::HeaderValue,
                    location: format!("header.{name}"),
                    original_value: value.clone(),
                },
            ) {
                return ExtractionReport { points, truncated };
            }
        }
    }

    // 4. Cookie pairs
    if config.include_cookies {
        for (name, value) in &exchange.request_headers {
            if !name.eq_ignore_ascii_case("cookie") {
                continue;
            }
            for part in value.split(';') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (cookie_name, cookie_val) = match trimmed.split_once('=') {
                    Some((k, v)) => (k.trim(), v.trim()),
                    None => (trimmed, ""),
                };
                if cookie_name.is_empty() {
                    continue;
                }
                if !push_point(
                    &mut points,
                    config.max_points,
                    &mut truncated,
                    InsertionPoint {
                        kind: InsertionPointKind::CookieValue,
                        location: format!("cookie.{cookie_name}"),
                        original_value: cookie_val.to_string(),
                    },
                ) {
                    return ExtractionReport { points, truncated };
                }
            }
        }
    }

    // 5. Request body (form-urlencoded or JSON)
    if exchange.request_body.is_empty() {
        return ExtractionReport { points, truncated };
    }
    if exchange.request_body.len() > config.max_body_bytes {
        truncated = true;
        return ExtractionReport { points, truncated };
    }

    let Some(media_type) = request_media_type(&exchange.request_headers) else {
        return ExtractionReport { points, truncated };
    };

    if media_type == "application/x-www-form-urlencoded" {
        let Ok(body_str) = std::str::from_utf8(&exchange.request_body) else {
            return ExtractionReport { points, truncated };
        };
        for (name, value) in url::form_urlencoded::parse(body_str.as_bytes()) {
            let name_owned = name.into_owned();
            let value_owned = value.into_owned();
            if name_owned.is_empty() && value_owned.is_empty() {
                continue;
            }
            let loc = format!("form.{name_owned}");
            if config.include_param_names
                && !push_point(
                    &mut points,
                    config.max_points,
                    &mut truncated,
                    InsertionPoint {
                        kind: InsertionPointKind::FormParamName,
                        location: loc.clone(),
                        original_value: name_owned,
                    },
                )
            {
                return ExtractionReport { points, truncated };
            }
            if !push_point(
                &mut points,
                config.max_points,
                &mut truncated,
                InsertionPoint {
                    kind: InsertionPointKind::FormParamValue,
                    location: loc,
                    original_value: value_owned,
                },
            ) {
                return ExtractionReport { points, truncated };
            }
        }
    } else if is_json_media_type(&media_type)
        && let Ok((root, json_truncated)) =
            parse_json_bounded(&exchange.request_body, config.max_depth)
    {
        if json_truncated {
            truncated = true;
        }
        walk_json_insertion_points(&root, config, &mut points, &mut truncated);
    }

    ExtractionReport { points, truncated }
}

fn push_point(
    points: &mut Vec<InsertionPoint>,
    max_points: usize,
    truncated: &mut bool,
    point: InsertionPoint,
) -> bool {
    if points.len() >= max_points {
        *truncated = true;
        return false;
    }
    points.push(point);
    true
}

enum JsonWalkTask<'a> {
    Value {
        path: String,
        node: &'a JsonNode,
        in_array: bool,
    },
    ObjectKey {
        path: String,
        key: &'a str,
    },
}

fn walk_json_insertion_points(
    root: &JsonNode,
    config: &InsertionPointConfig,
    points: &mut Vec<InsertionPoint>,
    truncated: &mut bool,
) {
    let mut stack = vec![JsonWalkTask::Value {
        path: "$".to_string(),
        node: root,
        in_array: false,
    }];

    while let Some(task) = stack.pop() {
        match task {
            JsonWalkTask::ObjectKey { path, key } => {
                if !push_point(
                    points,
                    config.max_points,
                    truncated,
                    InsertionPoint {
                        kind: InsertionPointKind::JsonKey,
                        location: format!("json:{path}"),
                        original_value: key.to_string(),
                    },
                ) {
                    return;
                }
            }
            JsonWalkTask::Value {
                path,
                node,
                in_array,
            } => match node {
                JsonNode::Object(map) => {
                    for (key, val) in map.iter().rev() {
                        let child_path = format_json_child_path(&path, key);
                        stack.push(JsonWalkTask::Value {
                            path: child_path.clone(),
                            node: val,
                            in_array: false,
                        });
                        if config.include_param_names {
                            stack.push(JsonWalkTask::ObjectKey {
                                path: child_path,
                                key: key.as_str(),
                            });
                        }
                    }
                }
                JsonNode::Array(items) => {
                    for (idx, item) in items.iter().enumerate().rev() {
                        stack.push(JsonWalkTask::Value {
                            path: format!("{path}[{idx}]"),
                            node: item,
                            in_array: true,
                        });
                    }
                }
                JsonNode::String(s) => {
                    let kind = if in_array {
                        InsertionPointKind::JsonArrayElement
                    } else {
                        InsertionPointKind::JsonStringValue
                    };
                    if !push_point(
                        points,
                        config.max_points,
                        truncated,
                        InsertionPoint {
                            kind,
                            location: format!("json:{path}"),
                            original_value: s.clone(),
                        },
                    ) {
                        return;
                    }
                }
                JsonNode::Primitive(p) => {
                    let kind = if in_array {
                        InsertionPointKind::JsonArrayElement
                    } else {
                        InsertionPointKind::JsonPrimitiveValue
                    };
                    if !push_point(
                        points,
                        config.max_points,
                        truncated,
                        InsertionPoint {
                            kind,
                            location: format!("json:{path}"),
                            original_value: p.clone(),
                        },
                    ) {
                        return;
                    }
                }
                JsonNode::Truncated => {
                    *truncated = true;
                }
            },
        }
    }
}

fn format_json_child_path(parent: &str, key: &str) -> String {
    let is_simple_ident = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if is_simple_ident {
        format!("{parent}.{key}")
    } else {
        let escaped = key.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{parent}[\"{escaped}\"]")
    }
}

// ============================================================================
// Iterative Bounded JSON Parser (Zero Recursion, Stack-Overflow Safe)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonNode {
    Object(BTreeMap<String, JsonNode>),
    Array(Vec<JsonNode>),
    String(String),
    Primitive(String),
    Truncated,
}

impl Drop for JsonNode {
    fn drop(&mut self) {
        let mut pending = Vec::new();
        match self {
            Self::Object(map) => {
                for (_, val) in std::mem::take(map) {
                    pending.push(val);
                }
            }
            Self::Array(items) => {
                pending.extend(std::mem::take(items));
            }
            Self::String(_) | Self::Primitive(_) | Self::Truncated => return,
        }
        while let Some(mut node) = pending.pop() {
            match &mut node {
                Self::Object(map) => {
                    for (_, val) in std::mem::take(map) {
                        pending.push(val);
                    }
                }
                Self::Array(items) => {
                    pending.extend(std::mem::take(items));
                }
                Self::String(_) | Self::Primitive(_) | Self::Truncated => {}
            }
        }
    }
}

enum JsonContainer {
    Object {
        entries: BTreeMap<String, JsonNode>,
        current_key: Option<String>,
    },
    Array {
        items: Vec<JsonNode>,
    },
}

struct JsonCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn consume_literal(&mut self, literal: &[u8]) -> Result<(), ()> {
        let end = self.pos.checked_add(literal.len()).ok_or(())?;
        let slice = self.bytes.get(self.pos..end).ok_or(())?;
        if slice == literal {
            self.pos = end;
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.bump() != Some(b'"') {
            return Err(());
        }
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    let tail = self.src.get(chunk_start..self.pos).ok_or(())?;
                    out.push_str(tail);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let prefix = self.src.get(chunk_start..self.pos).ok_or(())?;
                    out.push_str(prefix);
                    self.pos += 1;
                    let esc = self.bump().ok_or(())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // UTF-16 high surrogate must be followed by \uXXXX low surrogate.
                                let next_two = self.pos.checked_add(2).ok_or(())?;
                                if self.bytes.get(self.pos..next_two) != Some(b"\\u") {
                                    return Err(());
                                }
                                self.pos = next_two;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(());
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined).ok_or(())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(());
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or(())?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(()),
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => return Err(()),
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(())
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        let end = self.pos.checked_add(4).ok_or(())?;
        let slice = self.src.get(self.pos..end).ok_or(())?;
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(());
        }
        self.pos = end;
        u16::from_str_radix(slice, 16).map_err(|_| ())
    }

    fn parse_number(&mut self) -> Result<String, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = self.src.get(start..self.pos).ok_or(())?;
        Ok(slice.to_string())
    }

    /// Skip a JSON container (`{...}` or `[...]`) beyond `max_depth` iteratively using an
    /// explicit byte stack on the heap so 10,000+ levels never overflow the call stack.
    fn skip_balanced_container(&mut self) -> Result<(), ()> {
        let open = self.bump().ok_or(())?;
        let initial_close = match open {
            b'{' => b'}',
            b'[' => b']',
            _ => return Err(()),
        };
        let mut expected_closers = vec![initial_close];

        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    let _ = self.parse_string()?;
                }
                b'{' => {
                    self.pos += 1;
                    expected_closers.push(b'}');
                }
                b'[' => {
                    self.pos += 1;
                    expected_closers.push(b']');
                }
                b'}' | b']' => {
                    self.pos += 1;
                    let expected = expected_closers.pop().ok_or(())?;
                    if b != expected {
                        return Err(());
                    }
                    if expected_closers.is_empty() {
                        return Ok(());
                    }
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(())
    }
}

fn attach_json_value(
    stack: &mut [JsonContainer],
    root: &mut Option<JsonNode>,
    value: JsonNode,
) -> Result<(), ()> {
    if let Some(top) = stack.last_mut() {
        match top {
            JsonContainer::Object {
                entries,
                current_key,
            } => {
                let key = current_key.take().ok_or(())?;
                entries.insert(key, value);
            }
            JsonContainer::Array { items } => {
                items.push(value);
            }
        }
        Ok(())
    } else if root.is_none() {
        *root = Some(value);
        Ok(())
    } else {
        Err(())
    }
}

fn parse_json_bounded(bytes: &[u8], max_depth: usize) -> Result<(JsonNode, bool), ()> {
    let src = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut cursor = JsonCursor::new(src);
    let mut stack: Vec<JsonContainer> = Vec::new();
    let mut root: Option<JsonNode> = None;
    let mut expecting_value = true;
    let mut truncated = false;

    loop {
        cursor.skip_ws();
        if expecting_value {
            let next = cursor.peek().ok_or(())?;
            match next {
                b'{' => {
                    if stack.len() >= max_depth {
                        cursor.skip_balanced_container()?;
                        truncated = true;
                        attach_json_value(&mut stack, &mut root, JsonNode::Truncated)?;
                        expecting_value = false;
                    } else {
                        cursor.bump();
                        cursor.skip_ws();
                        if cursor.peek() == Some(b'}') {
                            cursor.bump();
                            attach_json_value(
                                &mut stack,
                                &mut root,
                                JsonNode::Object(BTreeMap::new()),
                            )?;
                            expecting_value = false;
                        } else {
                            let key = cursor.parse_string()?;
                            cursor.skip_ws();
                            if cursor.bump() != Some(b':') {
                                return Err(());
                            }
                            stack.push(JsonContainer::Object {
                                entries: BTreeMap::new(),
                                current_key: Some(key),
                            });
                            expecting_value = true;
                        }
                    }
                }
                b'[' => {
                    if stack.len() >= max_depth {
                        cursor.skip_balanced_container()?;
                        truncated = true;
                        attach_json_value(&mut stack, &mut root, JsonNode::Truncated)?;
                        expecting_value = false;
                    } else {
                        cursor.bump();
                        cursor.skip_ws();
                        if cursor.peek() == Some(b']') {
                            cursor.bump();
                            attach_json_value(&mut stack, &mut root, JsonNode::Array(Vec::new()))?;
                            expecting_value = false;
                        } else {
                            stack.push(JsonContainer::Array { items: Vec::new() });
                            expecting_value = true;
                        }
                    }
                }
                b'"' => {
                    let s = cursor.parse_string()?;
                    attach_json_value(&mut stack, &mut root, JsonNode::String(s))?;
                    expecting_value = false;
                }
                b't' => {
                    cursor.consume_literal(b"true")?;
                    attach_json_value(
                        &mut stack,
                        &mut root,
                        JsonNode::Primitive("true".to_string()),
                    )?;
                    expecting_value = false;
                }
                b'f' => {
                    cursor.consume_literal(b"false")?;
                    attach_json_value(
                        &mut stack,
                        &mut root,
                        JsonNode::Primitive("false".to_string()),
                    )?;
                    expecting_value = false;
                }
                b'n' => {
                    cursor.consume_literal(b"null")?;
                    attach_json_value(
                        &mut stack,
                        &mut root,
                        JsonNode::Primitive("null".to_string()),
                    )?;
                    expecting_value = false;
                }
                b'-' | b'0'..=b'9' => {
                    let num = cursor.parse_number()?;
                    attach_json_value(&mut stack, &mut root, JsonNode::Primitive(num))?;
                    expecting_value = false;
                }
                _ => return Err(()),
            }
        } else if let Some(top) = stack.last_mut() {
            let next = cursor.peek().ok_or(())?;
            match top {
                JsonContainer::Object { current_key, .. } => match next {
                    b',' => {
                        cursor.bump();
                        cursor.skip_ws();
                        let key = cursor.parse_string()?;
                        cursor.skip_ws();
                        if cursor.bump() != Some(b':') {
                            return Err(());
                        }
                        *current_key = Some(key);
                        expecting_value = true;
                    }
                    b'}' => {
                        cursor.bump();
                        if let Some(JsonContainer::Object { entries, .. }) = stack.pop() {
                            attach_json_value(&mut stack, &mut root, JsonNode::Object(entries))?;
                        } else {
                            return Err(());
                        }
                    }
                    _ => return Err(()),
                },
                JsonContainer::Array { .. } => match next {
                    b',' => {
                        cursor.bump();
                        expecting_value = true;
                    }
                    b']' => {
                        cursor.bump();
                        if let Some(JsonContainer::Array { items }) = stack.pop() {
                            attach_json_value(&mut stack, &mut root, JsonNode::Array(items))?;
                        } else {
                            return Err(());
                        }
                    }
                    _ => return Err(()),
                },
            }
        } else {
            if cursor.pos != cursor.bytes.len() {
                return Err(());
            }
            let finished = root.ok_or(())?;
            return Ok((finished, truncated));
        }
    }
}

// ============================================================================
// Shared Normalization & Policy Helpers
// ============================================================================

fn normalize_scheme(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        "http".to_string()
    } else {
        trimmed
    }
}

fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_tls_scheme(scheme: &str) -> bool {
    matches!(scheme, "https" | "wss")
}

fn evaluate_origin_in_scope(policy: &ScopePolicy, host: &str, port: u16) -> bool {
    let host_port = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    matches!(
        policy.evaluate_host(&host_port, ActionRisk::Passive),
        PolicyDecision::Allow
    )
}

fn split_host_and_port(raw_host: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw_host.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (normalize_host(ipv6), port);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (normalize_host(h), port);
    }
    (normalize_host(trimmed), default_port)
}

fn extract_query_string(raw_path: &str) -> Option<&str> {
    let without_fragment = raw_path.split('#').next().unwrap_or(raw_path);
    let (_, query) = without_fragment.split_once('?')?;
    if query.is_empty() { None } else { Some(query) }
}

fn normalize_path_segments(raw_path: &str) -> Vec<String> {
    let without_fragment = raw_path.split('#').next().unwrap_or(raw_path);
    let path_only = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let mut segments = Vec::new();
    for part in path_only.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            seg => segments.push(seg.to_string()),
        }
    }
    segments
}

fn header_ci<'a>(headers: &'a BTreeMap<String, String>, target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

fn extract_media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase()
}

fn request_media_type(headers: &BTreeMap<String, String>) -> Option<String> {
    header_ci(headers, "content-type").map(extract_media_type)
}

fn is_json_media_type(media_type: &str) -> bool {
    media_type == "application/json" || media_type.ends_with("+json")
}

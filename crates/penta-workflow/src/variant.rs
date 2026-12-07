//! White-Box ↔ Black-Box Route Jump & 1-Click Deterministic Variant Analysis (`W13`).
//!
//! Provides:
//! 1. Linear `O(N)` bounded HTTP route extraction across common web frameworks
//!    (Express, Fastify, Next.js, Rust Axum/Actix/Rocket, Python FastAPI/Flask/Django,
//!    Go `net/http`/Gin/Chi, and Java/Kotlin Spring) with zero regular expressions.
//! 2. Bidirectional mapping between extracted [`SourceRoute`] declarations,
//!    captured [`AssetGraph`] endpoints, and HTTP [`TrafficRecord`] entries with
//!    deterministic confidence scoring (`0..=100`).
//! 3. Safe, YAML-injection-proof `Opengrep`/Semgrep-compatible YAML rule generation
//!    from confirmed findings and a confined pure-Rust deterministic variant scanner
//!    operating over [`ConfinedRepo`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use penta_core::{
    AssetGraph, AssetKind, AssetNode, CodeReviewAnnotationRecord, CodeReviewError, ConfinedRepo,
    FindingRecord, TrafficRecord,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum source routes extracted from a single file.
pub const MAX_ROUTES_PER_FILE: usize = 256;
/// Maximum source routes extracted across an entire repository.
pub const MAX_ROUTES_PER_REPO: usize = 4_096;
/// Maximum byte length allowed for an extracted route path.
pub const MAX_ROUTE_PATH_LEN: usize = 512;
/// Maximum bytes inspected per source line during route extraction and variant sweeping.
pub const MAX_LINE_SCAN_BYTES: usize = 4_096;
/// Maximum files inspected during repository route extraction or local variant sweep.
pub const MAX_SWEEP_FILES: usize = 4_096;
/// Maximum variant matches returned from a single sweep.
pub const MAX_VARIANT_MATCHES: usize = 512;
/// Maximum byte length of a generated Opengrep rule identifier.
pub const MAX_RULE_ID_LEN: usize = 128;
/// Maximum byte length of a stored match snippet.
pub const MAX_SNIPPET_BYTES: usize = 240;
/// Maximum byte size accepted when parsing an Opengrep YAML rule file (256 KiB).
pub const MAX_YAML_RULE_BYTES: usize = 256 * 1024;
/// Maximum number of rules allowed in a parsed Opengrep YAML rule file.
pub const MAX_RULES_PER_FILE: usize = 64;

/// Errors returned by route extraction, Opengrep YAML rule generation/parsing, and variant sweeping.
#[derive(Debug, Error)]
pub enum VariantError {
    #[error("confined repository error: {0}")]
    Repo(#[from] CodeReviewError),
    #[error("Opengrep YAML serialization/parsing error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("Opengrep YAML rule exceeds maximum size limit of {limit} bytes")]
    YamlTooLarge { limit: usize },
    #[error("invalid Opengrep rule: {0}")]
    InvalidRule(String),
    #[error("invalid variant finding input: {0}")]
    InvalidInput(String),
}

/// Supported web framework families for deterministic white-box route extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteFramework {
    Express,
    Fastify,
    NextJs,
    Axum,
    Actix,
    Rocket,
    FastApi,
    Flask,
    Django,
    GoNetHttp,
    Gin,
    Chi,
    Spring,
}

impl RouteFramework {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Express => "express",
            Self::Fastify => "fastify",
            Self::NextJs => "nextjs",
            Self::Axum => "axum",
            Self::Actix => "actix",
            Self::Rocket => "rocket",
            Self::FastApi => "fastapi",
            Self::Flask => "flask",
            Self::Django => "django",
            Self::GoNetHttp => "go_net_http",
            Self::Gin => "gin",
            Self::Chi => "chi",
            Self::Spring => "spring",
        }
    }
}

impl fmt::Display for RouteFramework {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized HTTP verb for extracted routes and captured traffic/endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Any,
}

impl HttpMethod {
    /// Parse a case-insensitive HTTP method token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" | "DEL" => Some(Self::Delete),
            "HEAD" => Some(Self::Head),
            "OPTIONS" => Some(Self::Options),
            "ANY" | "ALL" | "*" => Some(Self::Any),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Any => "ANY",
        }
    }

    /// Returns `(matches, is_exact_match)`.
    #[must_use]
    pub const fn compare(self, other: Self) -> (bool, bool) {
        if matches!(self, Self::Any) || matches!(other, Self::Any) {
            (true, false)
        } else if self as u8 == other as u8 {
            (true, true)
        } else {
            (false, false)
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// HTTP route extracted deterministically from white-box source code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRoute {
    pub method: HttpMethod,
    pub raw_path: String,
    pub normalized_path: String,
    pub file_path: String,
    pub line: u32,
    pub framework: RouteFramework,
    pub handler: Option<String>,
}

/// Matched HTTP [`TrafficRecord`] linked to a white-box [`SourceRoute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRouteMatch {
    pub traffic_id: i64,
    pub method: String,
    pub host: String,
    pub raw_path: String,
    pub normalized_path: String,
    pub status_code: u16,
    pub confidence: u8,
    pub captured_params: BTreeMap<String, String>,
}

/// Matched [`AssetGraph`] endpoint linked to a white-box [`SourceRoute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEndpointMatch {
    pub asset_id: String,
    pub label: String,
    pub normalized_path: String,
    pub confidence: u8,
    pub captured_params: BTreeMap<String, String>,
}

/// White-box -> Black-box correlation record for one extracted [`SourceRoute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCorrelation {
    pub route: SourceRoute,
    pub matched_assets: Vec<AssetEndpointMatch>,
    pub matched_traffic: Vec<TrafficRouteMatch>,
}

/// Black-box -> White-box jump target ranked by deterministic confidence and route specificity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceJumpTarget {
    pub route: SourceRoute,
    pub confidence: u8,
    pub captured_params: BTreeMap<String, String>,
}

/// Bidirectional index bridging white-box source routes with black-box [`AssetGraph`]
/// endpoints and HTTP [`TrafficRecord`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteJumpIndex {
    pub correlations: Vec<RouteCorrelation>,
    pub traffic_to_source: BTreeMap<i64, Vec<SourceJumpTarget>>,
    pub asset_to_source: BTreeMap<String, Vec<SourceJumpTarget>>,
}

impl RouteJumpIndex {
    /// Build a bidirectional white-box <-> black-box jump index.
    #[must_use]
    pub fn build(routes: &[SourceRoute], graph: &AssetGraph, traffic: &[TrafficRecord]) -> Self {
        let snapshot = graph.export_snapshot();
        let asset_endpoints: Vec<ParsedAssetEndpoint> = snapshot
            .nodes
            .iter()
            .filter(|node| node.kind == AssetKind::Endpoint)
            .filter_map(parse_asset_endpoint)
            .collect();

        let compiled_routes: Vec<(&SourceRoute, Vec<PathSegment>)> = routes
            .iter()
            .map(|r| (r, parse_template_segments(&r.normalized_path)))
            .collect();

        let mut correlations = Vec::with_capacity(routes.len());
        let mut traffic_to_source: BTreeMap<i64, Vec<(SourceJumpTarget, usize, usize)>> =
            BTreeMap::new();
        let mut asset_to_source: BTreeMap<String, Vec<(SourceJumpTarget, usize, usize)>> =
            BTreeMap::new();

        for (route, template_segs) in &compiled_routes {
            let mut matched_assets = Vec::new();
            for ep in &asset_endpoints {
                let (method_ok, method_exact) = ep.method.compare_with_route(route.method);
                if !method_ok {
                    continue;
                }
                if let Some(m) = match_segments(template_segs, &ep.normalized_path, method_exact) {
                    matched_assets.push((
                        AssetEndpointMatch {
                            asset_id: ep.asset_id.clone(),
                            label: ep.label.clone(),
                            normalized_path: ep.normalized_path.clone(),
                            confidence: m.confidence,
                            captured_params: m.captured_params.clone(),
                        },
                        m.literal_count,
                        m.param_count,
                    ));
                    asset_to_source
                        .entry(ep.asset_id.clone())
                        .or_default()
                        .push((
                            SourceJumpTarget {
                                route: (*route).clone(),
                                confidence: m.confidence,
                                captured_params: m.captured_params,
                            },
                            m.literal_count,
                            m.param_count,
                        ));
                }
            }

            let mut matched_traffic = Vec::new();
            for rec in traffic {
                let rec_method = ObservedMethod::parse(&rec.method);
                let (method_ok, method_exact) = rec_method.compare_with_route(route.method);
                if !method_ok {
                    continue;
                }
                let norm_path = normalize_concrete_path(&rec.path);
                if let Some(m) = match_segments(template_segs, &norm_path, method_exact) {
                    matched_traffic.push((
                        TrafficRouteMatch {
                            traffic_id: rec.id,
                            method: rec.method.clone(),
                            host: rec.host.clone(),
                            raw_path: rec.path.clone(),
                            normalized_path: norm_path,
                            status_code: rec.status_code,
                            confidence: m.confidence,
                            captured_params: m.captured_params.clone(),
                        },
                        m.literal_count,
                        m.param_count,
                    ));
                    traffic_to_source.entry(rec.id).or_default().push((
                        SourceJumpTarget {
                            route: (*route).clone(),
                            confidence: m.confidence,
                            captured_params: m.captured_params,
                        },
                        m.literal_count,
                        m.param_count,
                    ));
                }
            }

            matched_assets.sort_by(|a, b| {
                b.0.confidence
                    .cmp(&a.0.confidence)
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.0.asset_id.cmp(&b.0.asset_id))
            });
            matched_traffic.sort_by(|a, b| {
                b.0.confidence
                    .cmp(&a.0.confidence)
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.0.traffic_id.cmp(&b.0.traffic_id))
            });

            correlations.push(RouteCorrelation {
                route: (*route).clone(),
                matched_assets: matched_assets.into_iter().map(|(x, _, _)| x).collect(),
                matched_traffic: matched_traffic.into_iter().map(|(x, _, _)| x).collect(),
            });
        }

        correlations.sort_by(|a, b| {
            a.route
                .file_path
                .cmp(&b.route.file_path)
                .then_with(|| a.route.line.cmp(&b.route.line))
                .then_with(|| a.route.method.cmp(&b.route.method))
                .then_with(|| a.route.normalized_path.cmp(&b.route.normalized_path))
        });

        let sort_targets =
            |mut list: Vec<(SourceJumpTarget, usize, usize)>| -> Vec<SourceJumpTarget> {
                list.sort_by(|a, b| {
                    b.0.confidence
                        .cmp(&a.0.confidence)
                        .then_with(|| b.1.cmp(&a.1))
                        .then_with(|| a.2.cmp(&b.2))
                        .then_with(|| a.0.route.file_path.cmp(&b.0.route.file_path))
                        .then_with(|| a.0.route.line.cmp(&b.0.route.line))
                        .then_with(|| a.0.route.method.cmp(&b.0.route.method))
                });
                list.into_iter().map(|(t, _, _)| t).collect()
            };

        let traffic_to_source = traffic_to_source
            .into_iter()
            .map(|(k, v)| (k, sort_targets(v)))
            .collect();
        let asset_to_source = asset_to_source
            .into_iter()
            .map(|(k, v)| (k, sort_targets(v)))
            .collect();

        Self {
            correlations,
            traffic_to_source,
            asset_to_source,
        }
    }

    /// Jump from a source file (and optional line number) to correlated black-box endpoints/traffic.
    #[must_use]
    pub fn jump_source_to_blackbox(
        &self,
        file_path: &str,
        line: Option<u32>,
    ) -> Vec<&RouteCorrelation> {
        self.correlations
            .iter()
            .filter(|c| c.route.file_path == file_path && line.is_none_or(|ln| c.route.line == ln))
            .collect()
    }

    /// Jump from a captured HTTP [`TrafficRecord`] ID to ranked white-box source routes.
    #[must_use]
    pub fn jump_traffic_to_source(&self, traffic_id: i64) -> &[SourceJumpTarget] {
        self.traffic_to_source
            .get(&traffic_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Jump from an [`AssetGraph`] endpoint ID to ranked white-box source routes.
    #[must_use]
    pub fn jump_asset_to_source(&self, asset_id: &str) -> &[SourceJumpTarget] {
        self.asset_to_source
            .get(asset_id)
            .map_or(&[], Vec::as_slice)
    }
}

/// Convenience wrapper for [`RouteJumpIndex::build`].
#[must_use]
pub fn correlate_routes_with_blackbox(
    routes: &[SourceRoute],
    graph: &AssetGraph,
    traffic: &[TrafficRecord],
) -> RouteJumpIndex {
    RouteJumpIndex::build(routes, graph, traffic)
}

/// Vulnerability sink family used for deterministic Opengrep YAML generation & local sweeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VariantSinkKind {
    SqlInjection,
    ShellCommandInjection,
    SsrfFetch,
    UnsafeDeserialization,
    MissingAuthMiddleware,
    CustomSnippet,
}

impl VariantSinkKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SqlInjection => "sql_injection",
            Self::ShellCommandInjection => "shell_command_injection",
            Self::SsrfFetch => "ssrf_fetch",
            Self::UnsafeDeserialization => "unsafe_deserialization",
            Self::MissingAuthMiddleware => "missing_auth_middleware",
            Self::CustomSnippet => "custom_snippet",
        }
    }

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::SqlInjection => "sqli",
            Self::ShellCommandInjection => "cmdi",
            Self::SsrfFetch => "ssrf",
            Self::UnsafeDeserialization => "deser",
            Self::MissingAuthMiddleware => "missing-auth",
            Self::CustomSnippet => "custom",
        }
    }

    #[must_use]
    pub const fn default_cwe(self) -> &'static str {
        match self {
            Self::SqlInjection => "CWE-89",
            Self::ShellCommandInjection => "CWE-78",
            Self::SsrfFetch => "CWE-918",
            Self::UnsafeDeserialization => "CWE-502",
            Self::MissingAuthMiddleware => "CWE-862",
            Self::CustomSnippet => "CWE-20",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sql_injection" | "sqli" => Some(Self::SqlInjection),
            "shell_command_injection" | "cmdi" | "shell" => Some(Self::ShellCommandInjection),
            "ssrf_fetch" | "ssrf" => Some(Self::SsrfFetch),
            "unsafe_deserialization" | "deser" | "deserialization" => {
                Some(Self::UnsafeDeserialization)
            }
            "missing_auth_middleware" | "missing_auth" | "missing-auth" => {
                Some(Self::MissingAuthMiddleware)
            }
            "custom_snippet" | "custom" => Some(Self::CustomSnippet),
            _ => None,
        }
    }
}

impl fmt::Display for VariantSinkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Confirmed finding input used to synthesize a 1-click Opengrep/Semgrep variant rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantFindingInput {
    pub finding_id: String,
    pub title: String,
    pub severity: String,
    pub vuln_class: String,
    pub file_path: String,
    pub line: u32,
    pub sink_snippet: String,
    pub language_hint: Option<String>,
    pub sink_kind: Option<VariantSinkKind>,
}

impl VariantFindingInput {
    /// Construct a variant input from a persisted Penta [`FindingRecord`] plus source anchor.
    #[must_use]
    pub fn from_finding_record(
        finding: &FindingRecord,
        file_path: impl Into<String>,
        line: u32,
        sink_snippet: impl Into<String>,
    ) -> Self {
        Self {
            finding_id: finding.id.clone(),
            title: finding.title.clone(),
            severity: finding.severity.clone(),
            vuln_class: finding.vuln_class.clone(),
            file_path: file_path.into(),
            line,
            sink_snippet: sink_snippet.into(),
            language_hint: None,
            sink_kind: None,
        }
    }

    /// Construct a variant input from a line-anchored [`CodeReviewAnnotationRecord`].
    #[must_use]
    pub fn from_code_review_annotation(
        annotation: &CodeReviewAnnotationRecord,
        sink_snippet: impl Into<String>,
    ) -> Self {
        Self {
            finding_id: annotation
                .linked_finding_id
                .clone()
                .unwrap_or_else(|| annotation.id.clone()),
            title: annotation.body.clone(),
            severity: annotation.severity.clone(),
            vuln_class: annotation.category.clone(),
            file_path: annotation.file_path.clone(),
            line: annotation.line_start,
            sink_snippet: sink_snippet.into(),
            language_hint: None,
            sink_kind: None,
        }
    }
}

/// Single `pattern:` entry inside an Opengrep `pattern-either:` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpengrepPatternClause {
    pub pattern: String,
}

/// Metadata attached to a generated Opengrep/Semgrep rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpengrepRuleMetadata {
    pub cwe: String,
    pub source_finding_id: String,
    pub source_file: String,
    pub source_line: u32,
    pub sink_kind: String,
    pub generator: String,
}

/// Single rule item inside an Opengrep/Semgrep YAML rule file (`rules: [...]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpengrepRuleSpec {
    pub id: String,
    pub languages: Vec<String>,
    pub severity: String,
    pub message: String,
    pub metadata: OpengrepRuleMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(rename = "pattern-either", skip_serializing_if = "Option::is_none")]
    pub pattern_either: Option<Vec<OpengrepPatternClause>>,
}

/// Root Opengrep/Semgrep YAML rule document (`rules: [...]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpengrepRuleFile {
    pub rules: Vec<OpengrepRuleSpec>,
}

/// Generated Opengrep variant rule bundle (typed spec + safely serialized YAML).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpengrepVariantRule {
    pub rule_id: String,
    pub sink_kind: VariantSinkKind,
    pub languages: Vec<String>,
    pub spec: OpengrepRuleFile,
    pub yaml: String,
}

/// Single line-anchored hit returned by [`run_local_variant_sweep`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantMatch {
    pub rule_id: String,
    pub file_path: String,
    pub line: u32,
    pub sink_kind: VariantSinkKind,
    pub is_origin: bool,
    pub matched_pattern: String,
    pub snippet: String,
}

/// Aggregated result of sweeping a [`ConfinedRepo`] with an [`OpengrepVariantRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantSweepReport {
    pub rule_id: String,
    pub sink_kind: VariantSinkKind,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub origin_matches: usize,
    pub variant_matches: usize,
    pub matches: Vec<VariantMatch>,
}

// ============================================================================
// Route Extraction (Linear O(N), zero regexes, bounded per-file & per-repo)
// ============================================================================

/// Extract HTTP routes deterministically across all readable source files in a [`ConfinedRepo`].
pub fn extract_routes_from_repo(repo: &ConfinedRepo) -> Result<Vec<SourceRoute>, VariantError> {
    let files = repo.list_files(MAX_SWEEP_FILES)?;
    let mut routes = Vec::new();
    for rel_path in files {
        if routes.len() >= MAX_ROUTES_PER_REPO {
            break;
        }
        if !is_route_source_file(&rel_path) {
            continue;
        }
        let Ok(content) = repo.read_file_to_string(&rel_path) else {
            continue;
        };
        let remaining = MAX_ROUTES_PER_REPO.saturating_sub(routes.len());
        let extracted = extract_routes_from_source(&rel_path, &content);
        routes.extend(extracted.into_iter().take(remaining));
    }
    dedup_and_sort_routes(&mut routes);
    Ok(routes)
}

/// Extract HTTP route declarations from a single source file using linear `O(N)` bounded scans.
#[must_use]
pub fn extract_routes_from_source(file_path: &str, content: &str) -> Vec<SourceRoute> {
    let norm_file = file_path.replace('\\', "/");
    let ext = file_extension_lower(&norm_file);
    let mut out = Vec::new();

    match ext.as_str() {
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => {
            extract_nextjs_routes(&norm_file, content, &mut out);
            extract_js_ts_routes(&norm_file, content, &mut out);
        }
        "rs" => {
            extract_rust_routes(&norm_file, content, &mut out);
        }
        "py" => {
            extract_python_routes(&norm_file, content, &mut out);
        }
        "go" => {
            extract_go_routes(&norm_file, content, &mut out);
        }
        "java" | "kt" => {
            extract_spring_routes(&norm_file, content, &mut out);
        }
        _ => {}
    }

    if out.len() > MAX_ROUTES_PER_FILE {
        out.truncate(MAX_ROUTES_PER_FILE);
    }
    dedup_and_sort_routes(&mut out);
    out
}

fn is_route_source_file(path: &str) -> bool {
    matches!(
        file_extension_lower(path).as_str(),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "rs" | "py" | "go" | "java" | "kt"
    )
}

fn file_extension_lower(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

fn push_route(
    out: &mut Vec<SourceRoute>,
    method: HttpMethod,
    raw_path: &str,
    file_path: &str,
    line: u32,
    framework: RouteFramework,
    handler: Option<String>,
) {
    if out.len() >= MAX_ROUTES_PER_FILE {
        return;
    }
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ROUTE_PATH_LEN {
        return;
    }
    let normalized_path = normalize_route_template(trimmed);
    if normalized_path.is_empty() {
        return;
    }
    out.push(SourceRoute {
        method,
        raw_path: trimmed.to_string(),
        normalized_path,
        file_path: file_path.to_string(),
        line: line.max(1),
        framework,
        handler,
    });
}

fn dedup_and_sort_routes(routes: &mut Vec<SourceRoute>) {
    routes.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.method.cmp(&b.method))
            .then_with(|| a.normalized_path.cmp(&b.normalized_path))
            .then_with(|| a.framework.cmp(&b.framework))
    });
    routes.dedup_by(|a, b| {
        a.file_path == b.file_path
            && a.line == b.line
            && a.method == b.method
            && a.normalized_path == b.normalized_path
    });
}

fn bounded_line(raw: &str) -> &str {
    let trimmed = raw.strip_suffix('\r').unwrap_or(raw);
    truncate_utf8(trimmed, MAX_LINE_SCAN_BYTES)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn extract_quoted_string_at(s: &str) -> Option<(String, &str)> {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    // Skip optional Python raw/format prefix `r"` / `r'`
    let (quote_idx, quote) = match bytes[0] {
        b'"' | b'\'' | b'`' => (0, bytes[0]),
        b'r' | b'R' if bytes.len() > 1 && matches!(bytes[1], b'"' | b'\'') => (1, bytes[1]),
        _ => return None,
    };
    let rest = &trimmed[quote_idx + 1..];
    let mut out = String::new();
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch as u32 == u32::from(quote) {
            return Some((out, &rest[idx + 1..]));
        }
        out.push(ch);
        if out.len() > MAX_ROUTE_PATH_LEN {
            return None;
        }
    }
    None
}

fn extract_first_quoted_string(s: &str) -> Option<(String, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'"' | b'\'' | b'`')
            && let Some(found) = extract_quoted_string_at(&s[i..])
        {
            return Some(found);
        }
        i += 1;
    }
    None
}

fn slice_until_matching_paren(after_open_paren: &str) -> &str {
    let mut depth: usize = 1;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in after_open_paren.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' => depth = depth.saturating_add(1),
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return &after_open_paren[..idx];
                }
            }
            _ => {}
        }
    }
    after_open_paren
}

fn extract_next_identifier(s: &str) -> Option<String> {
    let trimmed = s.trim_start_matches(|c: char| c.is_whitespace() || c == ',' || c == '&');
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut end = 1;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'.' | b':'))
    {
        end += 1;
    }
    let ident = &trimmed[..end];
    if ident.is_empty()
        || matches!(
            ident,
            "async" | "function" | "fn" | "pub" | "def" | "func" | "new" | "true" | "false"
        )
    {
        return None;
    }
    Some(ident.to_string())
}

fn receiver_before_dot(line: &str, dot_idx: usize) -> &str {
    let prefix = &line[..dot_idx];
    let bytes = prefix.as_bytes();
    let mut start = bytes.len();
    while start > 0 && (is_ident_char(bytes[start - 1]) || bytes[start - 1] == b'.') {
        start -= 1;
    }
    &prefix[start..]
}

fn is_non_router_js_receiver(receiver: &str) -> bool {
    let lower = receiver.to_ascii_lowercase();
    let leaf = lower.rsplit('.').next().unwrap_or(&lower);
    matches!(
        leaf,
        "headers"
            | "cookies"
            | "searchparams"
            | "urlsearchparams"
            | "params"
            | "query"
            | "cache"
            | "map"
            | "env"
            | "store"
            | "localstorage"
            | "sessionstorage"
            | "reflect"
            | "axios"
            | "got"
            | "ky"
            | "superagent"
            | "client"
            | "httpclient"
    )
}

fn join_route_prefix(prefix: &str, suffix: &str) -> String {
    let p = prefix.trim().trim_end_matches('/');
    let s = suffix.trim();
    if p.is_empty() || p == "/" {
        if s.starts_with('/') {
            s.to_string()
        } else {
            format!("/{s}")
        }
    } else if s.is_empty() || s == "/" {
        if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    } else if s.starts_with('/') {
        format!("{p}{s}")
    } else {
        format!("{p}/{s}")
    }
}

// --- Next.js App Router & Pages API ---

fn extract_nextjs_routes(file_path: &str, content: &str, out: &mut Vec<SourceRoute>) {
    let segments: Vec<&str> = file_path.split('/').collect();
    if segments.is_empty() {
        return;
    }

    // App Router: [src/]app/.../route.{ts,tsx,js,jsx,mjs}
    let app_start = if segments.first() == Some(&"app") {
        Some(1)
    } else if segments.len() >= 2 && segments[0] == "src" && segments[1] == "app" {
        Some(2)
    } else {
        None
    };

    if let Some(start) = app_start
        && let Some(file_name) = segments.last()
        && matches!(
            *file_name,
            "route.ts" | "route.tsx" | "route.js" | "route.jsx" | "route.mjs"
        )
    {
        let mut route_parts = Vec::new();
        for &seg in &segments[start..segments.len() - 1] {
            if seg.starts_with('(') && seg.ends_with(')') {
                continue; // Next.js route group does not appear in URL
            }
            route_parts.push(seg);
        }
        let raw_path = if route_parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", route_parts.join("/"))
        };

        let mut found_methods = false;
        for (idx, raw_line) in content.lines().enumerate() {
            let line = bounded_line(raw_line).trim_start();
            if !line.starts_with("export ") {
                continue;
            }
            for &(verb, method) in &[
                ("GET", HttpMethod::Get),
                ("POST", HttpMethod::Post),
                ("PUT", HttpMethod::Put),
                ("PATCH", HttpMethod::Patch),
                ("DELETE", HttpMethod::Delete),
                ("HEAD", HttpMethod::Head),
                ("OPTIONS", HttpMethod::Options),
            ] {
                if has_nextjs_exported_handler(line, verb) {
                    found_methods = true;
                    push_route(
                        out,
                        method,
                        &raw_path,
                        file_path,
                        u32::try_from(idx + 1).unwrap_or(u32::MAX),
                        RouteFramework::NextJs,
                        Some(verb.to_string()),
                    );
                }
            }
        }
        if !found_methods {
            push_route(
                out,
                HttpMethod::Any,
                &raw_path,
                file_path,
                1,
                RouteFramework::NextJs,
                None,
            );
        }
        return;
    }

    // Pages API Router: [src/]pages/api/**/*.{ts,tsx,js,jsx}
    let pages_api_start = if segments.len() >= 3 && segments[0] == "pages" && segments[1] == "api" {
        Some(2)
    } else if segments.len() >= 4
        && segments[0] == "src"
        && segments[1] == "pages"
        && segments[2] == "api"
    {
        Some(3)
    } else {
        None
    };

    if let Some(start) = pages_api_start {
        let mut route_parts = vec!["api".to_string()];
        for (i, &seg) in segments[start..].iter().enumerate() {
            let is_last = start + i + 1 == segments.len();
            if is_last {
                let stem = seg.split('.').next().unwrap_or(seg);
                if stem != "index" && !stem.is_empty() {
                    route_parts.push(stem.to_string());
                }
            } else {
                route_parts.push(seg.to_string());
            }
        }
        let raw_path = format!("/{}", route_parts.join("/"));
        let handler_line = content
            .lines()
            .enumerate()
            .find(|(_, l)| bounded_line(l).contains("export default"))
            .map_or(1, |(i, _)| u32::try_from(i + 1).unwrap_or(u32::MAX));
        push_route(
            out,
            HttpMethod::Any,
            &raw_path,
            file_path,
            handler_line,
            RouteFramework::NextJs,
            Some("default".to_string()),
        );
    }
}

fn has_nextjs_exported_handler(trimmed_line: &str, verb: &str) -> bool {
    let patterns = [
        format!("export async function {verb}("),
        format!("export async function {verb} "),
        format!("export function {verb}("),
        format!("export function {verb} "),
        format!("export const {verb} "),
        format!("export const {verb}="),
    ];
    patterns.iter().any(|p| trimmed_line.starts_with(p))
}

// --- Express & Fastify ---

fn extract_js_ts_routes(file_path: &str, content: &str, out: &mut Vec<SourceRoute>) {
    let file_mentions_fastify = content.contains("fastify") || content.contains("Fastify");
    let lines: Vec<&str> = content.lines().map(bounded_line).collect();

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*") {
            continue;
        }
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);

        // Pattern 1: app.get("/api/...", handler), router.post('/api/...', ...), fastify.delete(...)
        for &(token, method) in &[
            (".get(", HttpMethod::Get),
            (".post(", HttpMethod::Post),
            (".put(", HttpMethod::Put),
            (".patch(", HttpMethod::Patch),
            (".delete(", HttpMethod::Delete),
            (".head(", HttpMethod::Head),
            (".options(", HttpMethod::Options),
            (".all(", HttpMethod::Any),
        ] {
            let mut search_start = 0;
            while let Some(rel_pos) = line[search_start..].find(token) {
                let pos = search_start + rel_pos;
                search_start = pos + token.len();
                let receiver = receiver_before_dot(line, pos);
                if receiver.is_empty() || is_non_router_js_receiver(receiver) {
                    continue;
                }
                let after = &line[pos + token.len()..];
                if let Some((path, rest)) = extract_quoted_string_at(after)
                    && path.starts_with('/')
                {
                    let fw = if receiver.to_ascii_lowercase().contains("fastify")
                        || file_mentions_fastify
                    {
                        RouteFramework::Fastify
                    } else {
                        RouteFramework::Express
                    };
                    let handler = extract_next_identifier(rest);
                    push_route(out, method, &path, file_path, line_no, fw, handler);
                }
            }
        }

        // Pattern 2: fastify.route({ method: 'GET', url: '/api/v1/items/:id' })
        if let Some(pos) = line.find(".route(") {
            let receiver = receiver_before_dot(line, pos);
            if !receiver.is_empty() && !is_non_router_js_receiver(receiver) {
                let window_end = (idx + 7).min(lines.len());
                let raw_window = lines[idx..window_end].join(" ");
                let after_open = &raw_window[pos + ".route(".len()..];
                let call_args = slice_until_matching_paren(after_open);
                if let Some(url_val) = extract_js_object_string_prop(call_args, "url")
                    .or_else(|| extract_js_object_string_prop(call_args, "path"))
                    && url_val.starts_with('/')
                {
                    let method = extract_js_object_string_prop(call_args, "method")
                        .and_then(|m| HttpMethod::parse(&m))
                        .unwrap_or(HttpMethod::Any);
                    let fw = if receiver.to_ascii_lowercase().contains("fastify")
                        || file_mentions_fastify
                    {
                        RouteFramework::Fastify
                    } else {
                        RouteFramework::Express
                    };
                    push_route(out, method, &url_val, file_path, line_no, fw, None);
                }
            }
        }
    }
}

fn extract_js_object_string_prop(window: &str, key: &str) -> Option<String> {
    let needle = format!("{key}:");
    let mut start = 0;
    while let Some(rel) = window[start..].find(&needle) {
        let pos = start + rel;
        let prev_ok = pos == 0 || !is_ident_char(window.as_bytes()[pos - 1]);
        start = pos + needle.len();
        if !prev_ok {
            continue;
        }
        if let Some((val, _)) = extract_quoted_string_at(&window[pos + needle.len()..]) {
            return Some(val);
        }
    }
    None
}

// --- Rust: Axum, Actix, Rocket ---

fn extract_rust_routes(file_path: &str, content: &str, out: &mut Vec<SourceRoute>) {
    let mentions_rocket = content.contains("rocket::") || content.contains("#[rocket::");
    let mentions_actix = content.contains("actix_web") || content.contains("web::");
    let lines: Vec<&str> = content.lines().map(bounded_line).collect();

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);

        // Pattern 1: Attribute macros #[get("/api/...")], #[post(...)], #[rocket::get(...)], #[actix_web::get(...)]
        if trimmed.starts_with("#[") {
            for &(attr_name, method) in &[
                ("get(", HttpMethod::Get),
                ("post(", HttpMethod::Post),
                ("put(", HttpMethod::Put),
                ("patch(", HttpMethod::Patch),
                ("delete(", HttpMethod::Delete),
                ("head(", HttpMethod::Head),
                ("options(", HttpMethod::Options),
                ("route(", HttpMethod::Any),
            ] {
                if let Some(pos) = find_rust_attr_call(trimmed, attr_name) {
                    let after = &trimmed[pos + attr_name.len()..];
                    if let Some((path, rest)) = extract_quoted_string_at(after)
                        && path.starts_with('/')
                    {
                        let resolved_method = if method == HttpMethod::Any {
                            extract_named_quoted_arg(rest, "method")
                                .and_then(|m| HttpMethod::parse(&m))
                                .unwrap_or(HttpMethod::Any)
                        } else {
                            method
                        };
                        let fw = if path.contains('<')
                            || trimmed.contains("rocket::")
                            || rest.contains("data =")
                            || (mentions_rocket && !mentions_actix)
                        {
                            RouteFramework::Rocket
                        } else {
                            RouteFramework::Actix
                        };
                        let handler = find_next_rust_fn_name(&lines, idx + 1);
                        push_route(out, resolved_method, &path, file_path, line_no, fw, handler);
                    }
                }
            }
        }

        // Pattern 2: Axum / Actix `.route("/api/v1/users/:id", get(handler).post(create))`
        if let Some(pos) = line.find(".route(") {
            let after = &line[pos + ".route(".len()..];
            if let Some((path, _)) = extract_quoted_string_at(after)
                && path.starts_with('/')
            {
                let window_end = (idx + 5).min(lines.len());
                let raw_window = lines[idx..window_end].join(" ");
                let after_open = &raw_window[pos + ".route(".len()..];
                let call_args = slice_until_matching_paren(after_open);
                let fw = if call_args.contains("web::")
                    || (mentions_actix && !call_args.contains("axum"))
                {
                    RouteFramework::Actix
                } else {
                    RouteFramework::Axum
                };
                let methods = extract_rust_route_methods(call_args);
                if methods.is_empty() {
                    push_route(out, HttpMethod::Any, &path, file_path, line_no, fw, None);
                } else {
                    for (m, handler) in methods {
                        push_route(out, m, &path, file_path, line_no, fw, handler);
                    }
                }
            }
        }
    }
}

fn find_rust_attr_call(trimmed_attr: &str, attr_name: &str) -> Option<usize> {
    let pos = trimmed_attr.find(attr_name)?;
    if pos == 0 {
        return None;
    }
    let prev = trimmed_attr.as_bytes()[pos - 1];
    if matches!(prev, b'[' | b':' | b' ') {
        Some(pos)
    } else {
        None
    }
}

fn find_next_rust_fn_name(lines: &[&str], start_idx: usize) -> Option<String> {
    let end = (start_idx + 5).min(lines.len());
    for &line in &lines[start_idx..end] {
        if let Some(pos) = line.find("fn ") {
            let after = &line[pos + 3..];
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

fn extract_rust_route_methods(window: &str) -> Vec<(HttpMethod, Option<String>)> {
    let mut found = Vec::new();
    let specs: &[(&str, HttpMethod)] = &[
        ("get(", HttpMethod::Get),
        ("post(", HttpMethod::Post),
        ("put(", HttpMethod::Put),
        ("patch(", HttpMethod::Patch),
        ("delete(", HttpMethod::Delete),
        ("head(", HttpMethod::Head),
        ("options(", HttpMethod::Options),
        ("any(", HttpMethod::Any),
    ];
    for &(tok, method) in specs {
        let mut search = 0;
        while let Some(rel) = window[search..].find(tok) {
            let pos = search + rel;
            search = pos + tok.len();
            let prev_ok = pos == 0 || !is_ident_char(window.as_bytes()[pos - 1]);
            if !prev_ok {
                continue;
            }
            let after = &window[pos + tok.len()..];
            let handler = extract_next_identifier(after);
            if !found.iter().any(|(m, _)| *m == method) {
                found.push((method, handler));
            }
        }
    }
    found
}

// --- Python: FastAPI, Flask, Django ---

fn extract_python_routes(file_path: &str, content: &str, out: &mut Vec<SourceRoute>) {
    let mentions_flask = content.contains("flask") || content.contains("Blueprint");
    let mentions_fastapi = content.contains("fastapi") || content.contains("APIRouter");
    let lines: Vec<&str> = content.lines().map(bounded_line).collect();

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);

        // Decorators: @app.get("/api/..."), @router.post(...), @app.route("/api/...", methods=["POST"])
        if trimmed.starts_with('@') {
            for &(tok, default_method) in &[
                (".get(", Some(HttpMethod::Get)),
                (".post(", Some(HttpMethod::Post)),
                (".put(", Some(HttpMethod::Put)),
                (".patch(", Some(HttpMethod::Patch)),
                (".delete(", Some(HttpMethod::Delete)),
                (".head(", Some(HttpMethod::Head)),
                (".options(", Some(HttpMethod::Options)),
                (".api_route(", None),
                (".route(", None),
            ] {
                if let Some(pos) = trimmed.find(tok) {
                    let after = &trimmed[pos + tok.len()..];
                    if let Some((path, rest)) = extract_quoted_string_at(after)
                        && path.starts_with('/')
                    {
                        let fw = if tok == ".api_route(" || mentions_fastapi && !mentions_flask {
                            RouteFramework::FastApi
                        } else if tok == ".route(" || mentions_flask || path.contains('<') {
                            RouteFramework::Flask
                        } else {
                            RouteFramework::FastApi
                        };
                        let handler = find_next_python_def_name(&lines, idx + 1);
                        if let Some(m) = default_method {
                            push_route(out, m, &path, file_path, line_no, fw, handler);
                        } else {
                            let methods = extract_python_methods_list(rest);
                            if methods.is_empty() {
                                // Flask `@app.route(...)` defaults to GET when `methods=` is omitted.
                                let fallback = if fw == RouteFramework::Flask {
                                    HttpMethod::Get
                                } else {
                                    HttpMethod::Any
                                };
                                push_route(out, fallback, &path, file_path, line_no, fw, handler);
                            } else {
                                for m in methods {
                                    push_route(
                                        out,
                                        m,
                                        &path,
                                        file_path,
                                        line_no,
                                        fw,
                                        handler.clone(),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // Django: path("api/users/<int:pk>/", views.user_detail) / re_path(r"^api/...", ...)
        for &tok in &["re_path(", "path("] {
            let mut search = 0;
            while let Some(rel) = trimmed[search..].find(tok) {
                let pos = search + rel;
                search = pos + tok.len();
                let prev_ok = pos == 0
                    || !(is_ident_char(trimmed.as_bytes()[pos - 1])
                        || trimmed.as_bytes()[pos - 1] == b'.');
                if !prev_ok {
                    continue;
                }
                let after = &trimmed[pos + tok.len()..];
                if let Some((raw, rest)) = extract_quoted_string_at(after) {
                    // Require comma + view handler or django-style route path (avoid Path("foo"))
                    if !rest.contains(',') {
                        continue;
                    }
                    let cleaned = raw.trim_start_matches('^').trim_end_matches('$');
                    let candidate = if cleaned.starts_with('/') {
                        cleaned.to_string()
                    } else {
                        format!("/{cleaned}")
                    };
                    let handler = extract_next_identifier(rest);
                    push_route(
                        out,
                        HttpMethod::Any,
                        &candidate,
                        file_path,
                        line_no,
                        RouteFramework::Django,
                        handler,
                    );
                }
            }
        }
    }
}

fn find_next_python_def_name(lines: &[&str], start_idx: usize) -> Option<String> {
    let end = (start_idx + 5).min(lines.len());
    for &line in &lines[start_idx..end] {
        let trimmed = line.trim_start();
        let rest = trimmed
            .strip_prefix("async def ")
            .or_else(|| trimmed.strip_prefix("def "));
        if let Some(after) = rest {
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

fn extract_python_methods_list(args: &str) -> Vec<HttpMethod> {
    let Some(pos) = args.find("methods") else {
        return Vec::new();
    };
    let rest = &args[pos + "methods".len()..];
    let Some(open) = rest.find(['[', '(']) else {
        return Vec::new();
    };
    let after_open = &rest[open + 1..];
    let Some(close) = after_open.find([']', ')']) else {
        return Vec::new();
    };
    let list_body = &after_open[..close];
    let mut methods = Vec::new();
    let mut cursor = list_body;
    while let Some((tok, next)) = extract_first_quoted_string(cursor) {
        if let Some(m) = HttpMethod::parse(&tok)
            && !methods.contains(&m)
        {
            methods.push(m);
        }
        cursor = next;
    }
    methods
}

// --- Go: net/http, Gin, Chi ---

fn extract_go_routes(file_path: &str, content: &str, out: &mut Vec<SourceRoute>) {
    let mut group_prefixes: BTreeMap<String, String> = BTreeMap::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = bounded_line(raw_line);
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);

        // Track Gin route groups: `v1 := r.Group("/api/v1")`
        if let Some(group_pos) = trimmed.find(".Group(")
            && let Some((prefix, _)) =
                extract_quoted_string_at(&trimmed[group_pos + ".Group(".len()..])
            && prefix.starts_with('/')
            && let Some(assign_pos) = trimmed.find(":=").or_else(|| trimmed.find('='))
            && assign_pos < group_pos
        {
            let var_name = trimmed[..assign_pos].trim();
            if !var_name.is_empty() && var_name.bytes().all(is_ident_char) {
                let parent_recv = receiver_before_dot(trimmed, group_pos);
                let full_prefix = if let Some(parent_p) = group_prefixes.get(parent_recv) {
                    join_route_prefix(parent_p, &prefix)
                } else {
                    prefix
                };
                group_prefixes.insert(var_name.to_string(), full_prefix);
            }
        }

        // Go net/http: HandleFunc("GET /api/...", handler) / Handle("/api/...", handler)
        for &tok in &[".HandleFunc(", ".Handle("] {
            if let Some(pos) = line.find(tok)
                && let Some((raw, rest)) = extract_quoted_string_at(&line[pos + tok.len()..])
            {
                let (method, path) = split_go_method_pattern(&raw);
                if path.starts_with('/') {
                    let handler = extract_next_identifier(rest);
                    push_route(
                        out,
                        method,
                        path,
                        file_path,
                        line_no,
                        RouteFramework::GoNetHttp,
                        handler,
                    );
                }
            }
        }

        // Gin uppercase methods: r.GET("/api/...", h), v1.POST("/users", h)
        for &(tok, method) in &[
            (".GET(", HttpMethod::Get),
            (".POST(", HttpMethod::Post),
            (".PUT(", HttpMethod::Put),
            (".PATCH(", HttpMethod::Patch),
            (".DELETE(", HttpMethod::Delete),
            (".HEAD(", HttpMethod::Head),
            (".OPTIONS(", HttpMethod::Options),
            (".Any(", HttpMethod::Any),
        ] {
            if let Some(pos) = line.find(tok) {
                let receiver = receiver_before_dot(line, pos);
                if let Some((raw_path, rest)) = extract_quoted_string_at(&line[pos + tok.len()..])
                    && raw_path.starts_with('/')
                {
                    let full_path = group_prefixes
                        .get(receiver)
                        .map_or_else(|| raw_path.clone(), |p| join_route_prefix(p, &raw_path));
                    let handler = extract_next_identifier(rest);
                    push_route(
                        out,
                        method,
                        &full_path,
                        file_path,
                        line_no,
                        RouteFramework::Gin,
                        handler,
                    );
                }
            }
        }

        // Chi TitleCase methods: r.Get("/api/{id}", h), r.Post(...), r.Method("GET", "/api", h)
        for &(tok, method) in &[
            (".Get(", HttpMethod::Get),
            (".Post(", HttpMethod::Post),
            (".Put(", HttpMethod::Put),
            (".Patch(", HttpMethod::Patch),
            (".Delete(", HttpMethod::Delete),
            (".Head(", HttpMethod::Head),
            (".Options(", HttpMethod::Options),
        ] {
            if let Some(pos) = line.find(tok) {
                let receiver = receiver_before_dot(line, pos);
                if receiver.eq_ignore_ascii_case("http") {
                    continue; // http.Get(...) is an outbound HTTP client call, not a server route!
                }
                if let Some((raw_path, rest)) = extract_quoted_string_at(&line[pos + tok.len()..])
                    && raw_path.starts_with('/')
                {
                    let handler = extract_next_identifier(rest);
                    push_route(
                        out,
                        method,
                        &raw_path,
                        file_path,
                        line_no,
                        RouteFramework::Chi,
                        handler,
                    );
                }
            }
        }

        if let Some(pos) = line.find(".Method(")
            && let Some((verb, rest1)) = extract_quoted_string_at(&line[pos + ".Method(".len()..])
            && let Some(method) = HttpMethod::parse(&verb)
            && let Some(after_comma) = rest1.split_once(',').map(|(_, r)| r)
            && let Some((raw_path, rest2)) = extract_quoted_string_at(after_comma)
            && raw_path.starts_with('/')
        {
            let handler = extract_next_identifier(rest2);
            push_route(
                out,
                method,
                &raw_path,
                file_path,
                line_no,
                RouteFramework::Chi,
                handler,
            );
        }
    }
}

fn split_go_method_pattern(raw: &str) -> (HttpMethod, &str) {
    let trimmed = raw.trim();
    if let Some((first, rest)) = trimmed.split_once(' ')
        && let Some(m) = HttpMethod::parse(first)
    {
        return (m, rest.trim());
    }
    (HttpMethod::Any, trimmed)
}

// --- Java / Kotlin Spring ---

fn extract_spring_routes(file_path: &str, content: &str, out: &mut Vec<SourceRoute>) {
    let lines: Vec<&str> = content.lines().map(bounded_line).collect();
    let mut class_prefix = String::new();
    let mut seen_class_decl = false;

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*") {
            continue;
        }
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);

        if !seen_class_decl
            && (trimmed.contains("class ") || trimmed.contains("interface "))
            && !trimmed.starts_with('@')
        {
            seen_class_decl = true;
        }

        if !trimmed.starts_with('@') {
            continue;
        }

        for &(ann, default_method) in &[
            ("@GetMapping", Some(HttpMethod::Get)),
            ("@PostMapping", Some(HttpMethod::Post)),
            ("@PutMapping", Some(HttpMethod::Put)),
            ("@PatchMapping", Some(HttpMethod::Patch)),
            ("@DeleteMapping", Some(HttpMethod::Delete)),
            ("@RequestMapping", None),
        ] {
            if let Some(after) = trimmed.strip_prefix(ann) {
                // Ensure exact annotation name boundary
                if let Some(next_ch) = after.chars().next()
                    && (next_ch.is_ascii_alphanumeric() || next_ch == '_')
                {
                    continue;
                }
                let args = after
                    .trim_start()
                    .strip_prefix('(')
                    .and_then(|s| s.rsplit_once(')').map(|(inner, _)| inner))
                    .unwrap_or("");
                let extracted_path = extract_spring_mapping_path(args);

                if ann == "@RequestMapping" && !seen_class_decl {
                    // Check if the next non-annotation line declares a class
                    if next_decl_is_class(&lines, idx + 1) {
                        if let Some(p) = extracted_path {
                            class_prefix = p;
                        }
                        continue;
                    }
                }

                let method = default_method
                    .or_else(|| extract_spring_request_method(args))
                    .unwrap_or(HttpMethod::Any);
                let full_path = match extracted_path {
                    Some(p) => join_route_prefix(&class_prefix, &p),
                    None if !class_prefix.is_empty() => class_prefix.clone(),
                    None => continue,
                };
                let handler = find_next_java_method_name(&lines, idx + 1);
                push_route(
                    out,
                    method,
                    &full_path,
                    file_path,
                    line_no,
                    RouteFramework::Spring,
                    handler,
                );
            }
        }
    }
}

fn next_decl_is_class(lines: &[&str], start_idx: usize) -> bool {
    let end = (start_idx + 6).min(lines.len());
    for &line in &lines[start_idx..end] {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('@') || trimmed.starts_with("//") {
            continue;
        }
        return trimmed.contains("class ") || trimmed.contains("interface ");
    }
    false
}

fn extract_spring_mapping_path(args: &str) -> Option<String> {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(val) = extract_named_quoted_arg(trimmed, "path")
        .or_else(|| extract_named_quoted_arg(trimmed, "value"))
    {
        return Some(val);
    }
    // Bare `@GetMapping("/users/{id}")` or `@GetMapping({"/users/{id}"})`
    let stripped = trimmed.trim_start_matches('{').trim_start();
    extract_quoted_string_at(stripped).map(|(p, _)| p)
}

fn extract_named_quoted_arg(args: &str, name: &str) -> Option<String> {
    let mut search = 0;
    while let Some(rel) = args[search..].find(name) {
        let pos = search + rel;
        search = pos + name.len();
        let prev_ok = pos == 0 || !is_ident_char(args.as_bytes()[pos - 1]);
        if !prev_ok {
            continue;
        }
        let after = args[pos + name.len()..].trim_start();
        if let Some(after_eq) = after.strip_prefix('=') {
            let candidate = after_eq.trim_start().trim_start_matches('{').trim_start();
            if let Some((val, _)) = extract_quoted_string_at(candidate) {
                return Some(val);
            }
        }
    }
    None
}

fn extract_spring_request_method(args: &str) -> Option<HttpMethod> {
    let pos = args.find("RequestMethod.")?;
    let rest = &args[pos + "RequestMethod.".len()..];
    let verb: String = rest.chars().take_while(char::is_ascii_alphabetic).collect();
    HttpMethod::parse(&verb)
}

fn find_next_java_method_name(lines: &[&str], start_idx: usize) -> Option<String> {
    let end = (start_idx + 5).min(lines.len());
    for &line in &lines[start_idx..end] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('@') || trimmed.starts_with("//") {
            continue;
        }
        if let Some(paren_idx) = trimmed.find('(') {
            let before = trimmed[..paren_idx].trim_end();
            let name = before
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()?;
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

// ============================================================================
// Path Normalization & Segment Matching (Bidirectional White-Box <-> Black-Box)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    Literal(String),
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone)]
struct SegmentMatchResult {
    confidence: u8,
    literal_count: usize,
    param_count: usize,
    captured_params: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedMethod {
    Known(HttpMethod),
    Unknown,
}

impl ObservedMethod {
    fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Self::Known(HttpMethod::Any)
        } else if let Some(m) = HttpMethod::parse(trimmed) {
            Self::Known(m)
        } else {
            Self::Unknown
        }
    }

    const fn compare_with_route(self, route_method: HttpMethod) -> (bool, bool) {
        match self {
            Self::Known(m) => route_method.compare(m),
            Self::Unknown => (matches!(route_method, HttpMethod::Any), false),
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedAssetEndpoint {
    asset_id: String,
    label: String,
    method: ObservedMethod,
    normalized_path: String,
}

/// Normalize a concrete URL or HTTP path (strip scheme/host, query string, fragment,
/// collapse duplicate slashes, strip trailing slash except for root `/`).
#[must_use]
pub fn normalize_concrete_path(raw: &str) -> String {
    let stripped = strip_scheme_and_authority(raw.trim());
    let without_frag = stripped.split('#').next().unwrap_or(stripped);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let mut segments = Vec::new();
    for seg in without_query.split('/') {
        if !seg.is_empty() {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// Normalize a framework route template to canonical `{param}` / `{*wildcard}` form.
#[must_use]
pub fn normalize_route_template(raw: &str) -> String {
    let cleaned = raw.trim().trim_start_matches('^').trim_end_matches('$');
    let stripped = strip_scheme_and_authority(cleaned);
    let without_frag = stripped.split('#').next().unwrap_or(stripped);
    let without_query = strip_query_outside_parens(without_frag);
    let segments = parse_template_segments(without_query);
    if segments.is_empty() {
        "/".to_string()
    } else {
        let mut out = String::new();
        for seg in segments {
            out.push('/');
            match seg {
                PathSegment::Literal(lit) => out.push_str(&lit),
                PathSegment::Param(name) => {
                    out.push('{');
                    out.push_str(&name);
                    out.push('}');
                }
                PathSegment::Wildcard(name) => {
                    out.push_str("{*");
                    out.push_str(&name);
                    out.push('}');
                }
            }
        }
        out
    }
}

fn strip_query_outside_parens(s: &str) -> &str {
    let mut depth: usize = 0;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            '?' if depth == 0 => return &s[..idx],
            _ => {}
        }
    }
    s
}

fn is_rfc3986_scheme(prefix: &str) -> bool {
    let Some((&first, rest)) = prefix.as_bytes().split_first() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn strip_scheme_and_authority(s: &str) -> &str {
    if let Some(scheme_pos) = s.find("://")
        && is_rfc3986_scheme(&s[..scheme_pos])
    {
        let after_scheme = &s[scheme_pos + 3..];
        if let Some(pos) = after_scheme.find(['/', '?', '#']) {
            if after_scheme.as_bytes()[pos] == b'/' {
                &after_scheme[pos..]
            } else {
                "/"
            }
        } else {
            "/"
        }
    } else {
        s
    }
}

fn parse_template_segments(raw_path: &str) -> Vec<PathSegment> {
    let mut out = Vec::new();
    for seg in raw_path.split('/') {
        if seg.is_empty() {
            continue;
        }
        out.push(classify_template_segment(seg));
    }
    out
}

fn classify_template_segment(seg: &str) -> PathSegment {
    // Express/Fastify/Axum/Gin `:id` or `:id(\d+)` or `:id?`
    if let Some(rest) = seg.strip_prefix(':') {
        let name = rest.split(['(', '?', ':']).next().unwrap_or(rest).trim();
        let clean = if name.is_empty() { "param" } else { name };
        return PathSegment::Param(clean.to_string());
    }

    // Axum/Actix/FastAPI/Chi/Spring/Go 1.22 `{id}`, `{id:int}`, `{*path}`
    if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        if let Some(wild) = inner.strip_prefix('*') {
            let clean = if wild.is_empty() { "wildcard" } else { wild };
            return PathSegment::Wildcard(clean.to_string());
        }
        let name = inner.split(':').next().unwrap_or(inner).trim();
        let clean = if name.is_empty() { "param" } else { name };
        return PathSegment::Param(clean.to_string());
    }

    // Flask/Django/Rocket `<id>`, `<int:id>`, `<path:rest>`, `<rest..>`
    if let Some(inner) = seg.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        if let Some(wild) = inner.strip_suffix("..") {
            let clean = if wild.is_empty() { "wildcard" } else { wild };
            return PathSegment::Wildcard(clean.to_string());
        }
        if let Some((ty, name)) = inner.split_once(':') {
            let clean = if name.trim().is_empty() {
                "param"
            } else {
                name.trim()
            };
            if ty.trim().eq_ignore_ascii_case("path") {
                return PathSegment::Wildcard(clean.to_string());
            }
            return PathSegment::Param(clean.to_string());
        }
        let clean = if inner.trim().is_empty() {
            "param"
        } else {
            inner.trim()
        };
        return PathSegment::Param(clean.to_string());
    }

    // Next.js `[id]`, `[...slug]`, `[[...slug]]`
    if let Some(inner_opt) = seg.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
        let name = inner_opt.trim_start_matches("...").trim();
        let clean = if name.is_empty() { "wildcard" } else { name };
        return PathSegment::Wildcard(clean.to_string());
    }
    if let Some(inner) = seg.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Some(wild) = inner.strip_prefix("...") {
            let clean = if wild.is_empty() { "wildcard" } else { wild };
            return PathSegment::Wildcard(clean.to_string());
        }
        let clean = if inner.trim().is_empty() {
            "param"
        } else {
            inner.trim()
        };
        return PathSegment::Param(clean.to_string());
    }

    // Django re_path `(?P<pk>\d+)`
    if let Some(after) = seg.strip_prefix("(?P<")
        && let Some((name, _)) = after.split_once('>')
    {
        let clean = if name.trim().is_empty() {
            "param"
        } else {
            name.trim()
        };
        return PathSegment::Param(clean.to_string());
    }

    // Express/Gin wildcard `*` or `*filepath`
    if let Some(rest) = seg.strip_prefix('*') {
        let clean = if rest.is_empty() { "wildcard" } else { rest };
        return PathSegment::Wildcard(clean.to_string());
    }

    PathSegment::Literal(seg.to_string())
}

fn match_segments(
    template: &[PathSegment],
    candidate_normalized: &str,
    method_exact: bool,
) -> Option<SegmentMatchResult> {
    let cand_parts: Vec<&str> = candidate_normalized
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if template.is_empty() {
        if cand_parts.is_empty() {
            let confidence = if method_exact { 100 } else { 88 };
            return Some(SegmentMatchResult {
                confidence,
                literal_count: 1,
                param_count: 0,
                captured_params: BTreeMap::new(),
            });
        }
        return None;
    }

    let mut captured = BTreeMap::new();
    let mut literal_count = 0usize;
    let mut param_count = 0usize;

    for (idx, t_seg) in template.iter().enumerate() {
        match t_seg {
            PathSegment::Wildcard(name) => {
                if idx >= cand_parts.len() {
                    return None;
                }
                param_count += 1;
                captured.insert(name.clone(), cand_parts[idx..].join("/"));
                let base: u8 = 80;
                let confidence = if method_exact {
                    base
                } else {
                    base.saturating_sub(12)
                };
                return Some(SegmentMatchResult {
                    confidence,
                    literal_count,
                    param_count,
                    captured_params: captured,
                });
            }
            PathSegment::Literal(lit) => {
                let &c_seg = cand_parts.get(idx)?;
                if c_seg != lit {
                    return None;
                }
                literal_count += 1;
            }
            PathSegment::Param(name) => {
                let &c_seg = cand_parts.get(idx)?;
                if c_seg.is_empty() {
                    return None;
                }
                param_count += 1;
                captured.insert(name.clone(), c_seg.to_string());
            }
        }
    }

    if cand_parts.len() != template.len() {
        return None;
    }

    let base: u8 = if param_count == 0 { 100 } else { 92 };
    let confidence = if method_exact {
        base
    } else {
        base.saturating_sub(12)
    };

    Some(SegmentMatchResult {
        confidence,
        literal_count,
        param_count,
        captured_params: captured,
    })
}

fn parse_asset_endpoint(node: &AssetNode) -> Option<ParsedAssetEndpoint> {
    let meta_method = node
        .metadata
        .get("method")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ObservedMethod::parse);
    let meta_path = node
        .metadata
        .get("path")
        .or_else(|| node.metadata.get("url"))
        .and_then(|v| v.as_str());

    let (label_method, label_path) = split_method_and_path(&node.label);
    let stripped_id = node.id.strip_prefix("endpoint:").unwrap_or(&node.id);
    let (id_method, id_path) = split_method_and_path(stripped_id);

    let raw_path = meta_path.or(label_path).or(id_path)?;
    let method = meta_method
        .or(label_method)
        .or(id_method)
        .unwrap_or(ObservedMethod::Known(HttpMethod::Any));

    // Preserve template syntax if the asset node itself stores a white-box template, else concrete normalize.
    let path_only = strip_scheme_and_authority(raw_path.trim());
    let normalized_path = if path_only.contains('{') || path_only.contains(':') {
        normalize_route_template(raw_path)
    } else {
        normalize_concrete_path(raw_path)
    };

    Some(ParsedAssetEndpoint {
        asset_id: node.id.clone(),
        label: node.label.clone(),
        method,
        normalized_path,
    })
}

fn parse_prefixed_method(token: &str) -> Option<ObservedMethod> {
    if let Some(m) = HttpMethod::parse(token) {
        Some(ObservedMethod::Known(m))
    } else if !token.is_empty() && token.bytes().all(|b| b.is_ascii_uppercase()) {
        Some(ObservedMethod::Unknown)
    } else {
        None
    }
}

fn split_method_and_path(raw: &str) -> (Option<ObservedMethod>, Option<&str>) {
    let trimmed = raw.trim();
    if let Some((first, rest)) = trimmed.split_once(' ')
        && let Some(m) = parse_prefixed_method(first)
    {
        let p = rest.trim();
        if p.starts_with('/') || p.contains("://") {
            return (Some(m), Some(p));
        }
    }
    if let Some((first, rest)) = trimmed.split_once(':')
        && !rest.starts_with("//")
        && let Some(m) = parse_prefixed_method(first)
    {
        let p = rest.trim();
        if p.starts_with('/') || p.contains("://") {
            return (Some(m), Some(p));
        }
    }
    if trimmed.starts_with('/') || trimmed.contains("://") {
        (None, Some(trimmed))
    } else {
        (None, None)
    }
}

// ============================================================================
// 1-Click Deterministic Opengrep / Semgrep YAML Rule Generator (Zero Injection)
// ============================================================================

/// Generate a deterministic, YAML-injection-proof Opengrep/Semgrep rule from a confirmed finding.
///
/// All YAML output is serialized via [`serde_yaml_ng::to_string`] over typed structs and
/// immediately verified via round-trip [`parse_opengrep_rule_yaml`].
pub fn generate_opengrep_variant_rule(
    input: &VariantFindingInput,
) -> Result<OpengrepVariantRule, VariantError> {
    if input.finding_id.trim().is_empty() && input.title.trim().is_empty() {
        return Err(VariantError::InvalidInput(
            "finding_id and title cannot both be empty".to_string(),
        ));
    }
    if input.file_path.trim().is_empty() {
        return Err(VariantError::InvalidInput(
            "file_path cannot be empty".to_string(),
        ));
    }

    let sink_kind = input
        .sink_kind
        .unwrap_or_else(|| classify_variant_sink(input));
    let languages = infer_opengrep_languages(input.language_hint.as_deref(), &input.file_path);
    let primary_lang = languages.first().map_or("generic", String::as_str);

    let id_seed = if input.finding_id.trim().is_empty() {
        &input.title
    } else {
        &input.finding_id
    };
    let rule_id = sanitize_rule_id(sink_kind, id_seed);
    let severity = map_opengrep_severity(&input.severity);

    let safe_finding_id = sanitize_single_line_scalar(&input.finding_id, 128);
    let safe_title = sanitize_single_line_scalar(&input.title, 180);
    let safe_file = sanitize_single_line_scalar(&input.file_path, 256);
    let safe_cwe = if input.vuln_class.trim().is_empty() {
        sink_kind.default_cwe().to_string()
    } else {
        sanitize_single_line_scalar(&input.vuln_class, 64)
    };

    let message = format!(
        "Variant candidate of {safe_finding_id} ({safe_title}) originally observed at {safe_file}:{}",
        input.line.max(1)
    );

    let patterns = build_opengrep_patterns(sink_kind, primary_lang, &input.sink_snippet);
    let (pattern, pattern_either) = if patterns.len() == 1 {
        (patterns.into_iter().next(), None)
    } else {
        (
            None,
            Some(
                patterns
                    .into_iter()
                    .map(|p| OpengrepPatternClause { pattern: p })
                    .collect(),
            ),
        )
    };

    let spec = OpengrepRuleFile {
        rules: vec![OpengrepRuleSpec {
            id: rule_id.clone(),
            languages: languages.clone(),
            severity: severity.to_string(),
            message,
            metadata: OpengrepRuleMetadata {
                cwe: safe_cwe,
                source_finding_id: safe_finding_id,
                source_file: safe_file,
                source_line: input.line.max(1),
                sink_kind: sink_kind.as_str().to_string(),
                generator: "penta-w13-variant".to_string(),
            },
            pattern,
            pattern_either,
        }],
    };

    let yaml = serde_yaml_ng::to_string(&spec)?;
    // Prove the serialized YAML is valid and obeys every structural invariant (including single rule).
    let roundtrip = parse_opengrep_rule_yaml(&yaml)?;
    if roundtrip.rules.len() != 1 || roundtrip.rules[0].id != rule_id {
        return Err(VariantError::InvalidRule(
            "serialized Opengrep YAML failed round-trip integrity check".to_string(),
        ));
    }

    Ok(OpengrepVariantRule {
        rule_id,
        sink_kind,
        languages,
        spec,
        yaml,
    })
}

/// Strictly parse and validate an Opengrep/Semgrep YAML rule document.
pub fn parse_opengrep_rule_yaml(yaml: &str) -> Result<OpengrepRuleFile, VariantError> {
    if yaml.len() > MAX_YAML_RULE_BYTES {
        return Err(VariantError::YamlTooLarge {
            limit: MAX_YAML_RULE_BYTES,
        });
    }
    let parsed: OpengrepRuleFile = serde_yaml_ng::from_str(yaml)?;
    if parsed.rules.is_empty() {
        return Err(VariantError::InvalidRule(
            "Opengrep rule document contains no rules".to_string(),
        ));
    }
    if parsed.rules.len() > MAX_RULES_PER_FILE {
        return Err(VariantError::InvalidRule(format!(
            "Opengrep rule document exceeds maximum of {MAX_RULES_PER_FILE} rules"
        )));
    }
    for rule in &parsed.rules {
        if rule.id.trim().is_empty()
            || rule.id.len() > MAX_RULE_ID_LEN
            || !rule
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(VariantError::InvalidRule(format!(
                "invalid rule id '{}'",
                rule.id
            )));
        }
        if rule.languages.is_empty() {
            return Err(VariantError::InvalidRule(format!(
                "rule '{}' must specify at least one language",
                rule.id
            )));
        }
        if !matches!(rule.severity.as_str(), "ERROR" | "WARNING" | "INFO") {
            return Err(VariantError::InvalidRule(format!(
                "rule '{}' has invalid severity '{}'",
                rule.id, rule.severity
            )));
        }
        if rule.message.trim().is_empty() {
            return Err(VariantError::InvalidRule(format!(
                "rule '{}' must have a non-empty message",
                rule.id
            )));
        }
        let has_single = rule.pattern.as_ref().is_some_and(|p| !p.trim().is_empty());
        let has_either = rule.pattern_either.as_ref().is_some_and(|list| {
            !list.is_empty() && list.iter().all(|c| !c.pattern.trim().is_empty())
        });
        if !has_single && !has_either {
            return Err(VariantError::InvalidRule(format!(
                "rule '{}' must define non-empty pattern or pattern-either",
                rule.id
            )));
        }
    }
    Ok(parsed)
}

/// Build safe, shell-free CLI arguments for running an external `opengrep` binary when requested.
pub fn build_opengrep_cli_args(
    rule_file: &Path,
    target_dir: &Path,
) -> Result<Vec<String>, VariantError> {
    let rule_str = validate_cli_path_arg("rule_file", rule_file, true)?;
    let target_str = validate_cli_path_arg("target_dir", target_dir, false)?;
    Ok(vec![
        "scan".to_string(),
        "--json".to_string(),
        "--quiet".to_string(),
        "--no-git-ignore".to_string(),
        "--config".to_string(),
        rule_str.to_string(),
        "--".to_string(),
        target_str.to_string(),
    ])
}

fn validate_cli_path_arg<'a>(
    field: &str,
    path: &'a Path,
    reject_scheme: bool,
) -> Result<&'a str, VariantError> {
    let raw = path
        .to_str()
        .ok_or_else(|| VariantError::InvalidInput(format!("{field} path must be valid UTF-8")))?;
    if raw.trim().is_empty() {
        return Err(VariantError::InvalidInput(format!(
            "{field} path cannot be empty or whitespace"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(VariantError::InvalidInput(format!(
            "{field} path cannot contain control or NUL characters"
        )));
    }
    if raw.trim_start().starts_with('-') {
        return Err(VariantError::InvalidInput(format!(
            "{field} path cannot start with '-'"
        )));
    }
    if reject_scheme && raw.contains("://") {
        return Err(VariantError::InvalidInput(format!(
            "{field} must be a local path, not a URL"
        )));
    }
    Ok(raw)
}

fn sanitize_rule_id(sink_kind: VariantSinkKind, seed: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in seed.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug.push_str("finding");
    }
    let full = format!("penta-variant-{}-{slug}", sink_kind.slug());
    truncate_utf8(&full, MAX_RULE_ID_LEN)
        .trim_end_matches('-')
        .to_string()
}

fn sanitize_single_line_scalar(raw: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch == '\0' {
            continue;
        }
        let mapped = if ch == '\r' || ch == '\n' || ch == '\t' || ch.is_control() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space || cleaned.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if cleaned.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        cleaned.push(mapped);
    }
    while cleaned.ends_with(' ') {
        cleaned.pop();
    }
    cleaned
}

fn map_opengrep_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" | "error" => "ERROR",
        "medium" | "warning" | "warn" => "WARNING",
        "low" | "info" | "informational" => "INFO",
        _ => "WARNING",
    }
}

fn infer_opengrep_languages(hint: Option<&str>, file_path: &str) -> Vec<String> {
    if let Some(h) = hint {
        let norm = h.trim().to_ascii_lowercase();
        if let Some(langs) = map_language_token(&norm) {
            return langs;
        }
    }
    match file_extension_lower(file_path).as_str() {
        "ts" | "tsx" => vec!["typescript".to_string(), "javascript".to_string()],
        "js" | "jsx" | "mjs" | "cjs" => vec!["javascript".to_string(), "typescript".to_string()],
        "py" => vec!["python".to_string()],
        "rs" => vec!["rust".to_string()],
        "go" => vec!["go".to_string()],
        "java" => vec!["java".to_string()],
        "kt" => vec!["kotlin".to_string()],
        _ => vec!["generic".to_string()],
    }
}

fn map_language_token(tok: &str) -> Option<Vec<String>> {
    match tok {
        "ts" | "typescript" => Some(vec!["typescript".to_string(), "javascript".to_string()]),
        "js" | "javascript" => Some(vec!["javascript".to_string(), "typescript".to_string()]),
        "py" | "python" => Some(vec!["python".to_string()]),
        "rs" | "rust" => Some(vec!["rust".to_string()]),
        "go" | "golang" => Some(vec!["go".to_string()]),
        "java" => Some(vec!["java".to_string()]),
        "kt" | "kotlin" => Some(vec!["kotlin".to_string()]),
        "generic" => Some(vec!["generic".to_string()]),
        _ => None,
    }
}

fn classify_variant_sink(input: &VariantFindingInput) -> VariantSinkKind {
    let combined = format!(
        "{} {} {}",
        input.vuln_class.to_ascii_lowercase(),
        input.title.to_ascii_lowercase(),
        input.sink_snippet.to_ascii_lowercase()
    );
    if combined.contains("cwe-89")
        || combined.contains("sqli")
        || combined.contains("sql injection")
        || combined.contains("sql_sink")
        || line_has_sql_injection_sink(&input.sink_snippet)
    {
        return VariantSinkKind::SqlInjection;
    }
    if combined.contains("cwe-78")
        || combined.contains("command injection")
        || combined.contains("shell_sink")
        || combined.contains("os command")
        || line_has_shell_injection_sink(&input.sink_snippet)
    {
        return VariantSinkKind::ShellCommandInjection;
    }
    if combined.contains("cwe-918")
        || combined.contains("ssrf")
        || line_has_ssrf_sink(&input.sink_snippet)
    {
        return VariantSinkKind::SsrfFetch;
    }
    if combined.contains("cwe-502")
        || combined.contains("deserializ")
        || line_has_deserialization_sink(&input.sink_snippet)
    {
        return VariantSinkKind::UnsafeDeserialization;
    }
    if combined.contains("cwe-862")
        || combined.contains("cwe-306")
        || combined.contains("missing auth")
        || combined.contains("auth middleware")
        || combined.contains("unauthenticated")
    {
        return VariantSinkKind::MissingAuthMiddleware;
    }
    VariantSinkKind::CustomSnippet
}

fn build_opengrep_patterns(
    sink_kind: VariantSinkKind,
    primary_lang: &str,
    snippet: &str,
) -> Vec<String> {
    match sink_kind {
        VariantSinkKind::SqlInjection => match primary_lang {
            "typescript" | "javascript" => vec![
                "$DB.query(`...${$INPUT}...`)".to_string(),
                "$DB.query($SQL + $INPUT)".to_string(),
                "$DB.execute(`...${$INPUT}...`)".to_string(),
                "$DB.execute($SQL + $INPUT)".to_string(),
            ],
            "python" => vec![
                "$CUR.execute(f\"...{$INPUT}...\")".to_string(),
                "$CUR.execute($SQL + $INPUT)".to_string(),
                "$CUR.execute($SQL % $INPUT)".to_string(),
                "$CUR.execute($SQL.format(...))".to_string(),
            ],
            "rust" => vec![
                "sqlx::query(&format!($FMT, ...))".to_string(),
                "$DB.execute(&format!($FMT, ...))".to_string(),
                "$DB.query(&format!($FMT, ...))".to_string(),
            ],
            "go" => vec![
                "$DB.Query(fmt.Sprintf($FMT, ...))".to_string(),
                "$DB.Exec(fmt.Sprintf($FMT, ...))".to_string(),
                "$DB.Query($SQL + $INPUT)".to_string(),
            ],
            "java" | "kotlin" => vec![
                "$STMT.executeQuery($SQL + $INPUT)".to_string(),
                "$STMT.executeUpdate($SQL + $INPUT)".to_string(),
                "$STMT.executeQuery(String.format($FMT, ...))".to_string(),
            ],
            _ => vec!["$DB.query($SQL + $INPUT)".to_string()],
        },
        VariantSinkKind::ShellCommandInjection => match primary_lang {
            "typescript" | "javascript" => vec![
                "exec(`...${$INPUT}...`)".to_string(),
                "exec($CMD + $INPUT)".to_string(),
                "execSync(`...${$INPUT}...`)".to_string(),
                "execSync($CMD + $INPUT)".to_string(),
            ],
            "python" => vec![
                "os.system($CMD)".to_string(),
                "subprocess.run($CMD, ..., shell=True, ...)".to_string(),
                "subprocess.Popen($CMD, ..., shell=True, ...)".to_string(),
            ],
            "rust" => vec![
                "Command::new(\"sh\").arg(\"-c\").arg($INPUT)".to_string(),
                "Command::new(\"bash\").arg(\"-c\").arg($INPUT)".to_string(),
            ],
            "go" => vec![
                "exec.Command(\"sh\", \"-c\", $INPUT)".to_string(),
                "exec.Command(\"bash\", \"-c\", $INPUT)".to_string(),
            ],
            "java" | "kotlin" => vec!["Runtime.getRuntime().exec($CMD)".to_string()],
            _ => vec!["exec($CMD + $INPUT)".to_string()],
        },
        VariantSinkKind::SsrfFetch => match primary_lang {
            "typescript" | "javascript" => vec![
                "fetch($URL)".to_string(),
                "axios.get($URL)".to_string(),
                "axios.post($URL, ...)".to_string(),
            ],
            "python" => vec![
                "requests.get($URL, ...)".to_string(),
                "requests.post($URL, ...)".to_string(),
                "urllib.request.urlopen($URL)".to_string(),
            ],
            "rust" => vec![
                "reqwest::get($URL)".to_string(),
                "$CLIENT.get($URL)".to_string(),
            ],
            "go" => vec![
                "http.Get($URL)".to_string(),
                "http.NewRequest($METHOD, $URL, ...)".to_string(),
            ],
            _ => vec!["fetch($URL)".to_string()],
        },
        VariantSinkKind::UnsafeDeserialization => match primary_lang {
            "python" => vec![
                "pickle.loads($DATA)".to_string(),
                "pickle.load($DATA)".to_string(),
                "yaml.load($DATA)".to_string(),
                "yaml.unsafe_load($DATA)".to_string(),
            ],
            "java" | "kotlin" => vec!["$OIS.readObject()".to_string()],
            "typescript" | "javascript" => {
                vec!["eval($DATA)".to_string(), "new Function($DATA)".to_string()]
            }
            _ => vec!["unserialize($DATA)".to_string()],
        },
        VariantSinkKind::MissingAuthMiddleware => match primary_lang {
            "typescript" | "javascript" => vec![
                "$APP.get(\"/admin/...\", $HANDLER)".to_string(),
                "$APP.post(\"/admin/...\", $HANDLER)".to_string(),
                "$ROUTER.delete(\"/api/...\", $HANDLER)".to_string(),
            ],
            "python" => vec!["@app.route(\"/admin/...\")\ndef $FN(...): ...".to_string()],
            _ => vec!["$ROUTER.route(\"/admin/...\", $HANDLER)".to_string()],
        },
        VariantSinkKind::CustomSnippet => {
            let safe = sanitize_single_line_scalar(snippet, 256);
            if safe.is_empty() {
                vec!["$SINK($INPUT)".to_string()]
            } else {
                vec![safe]
            }
        }
    }
}

// ============================================================================
// Pure-Rust Confined Deterministic Variant Scanner
// ============================================================================

/// Sweep a [`ConfinedRepo`] offline using a generated [`OpengrepVariantRule`].
///
/// Re-parses `rule.yaml` through [`parse_opengrep_rule_yaml`] first to guarantee the
/// YAML rule is syntactically and semantically valid before scanning any file.
pub fn run_local_variant_sweep(
    repo: &ConfinedRepo,
    rule: &OpengrepVariantRule,
) -> Result<VariantSweepReport, VariantError> {
    let parsed_file = parse_opengrep_rule_yaml(&rule.yaml)?;
    let parsed_rule = parsed_file.rules.first().ok_or_else(|| {
        VariantError::InvalidRule("parsed Opengrep rule file is empty".to_string())
    })?;

    let sink_kind =
        VariantSinkKind::parse(&parsed_rule.metadata.sink_kind).unwrap_or(rule.sink_kind);
    let custom_anchors = if sink_kind == VariantSinkKind::CustomSnippet {
        extract_custom_rule_anchors(parsed_rule)
    } else {
        Vec::new()
    };

    let files = repo.list_files(MAX_SWEEP_FILES)?;
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut matches = Vec::new();

    for rel_path in files {
        if matches.len() >= MAX_VARIANT_MATCHES {
            break;
        }
        if !file_matches_opengrep_languages(&rel_path, &parsed_rule.languages) {
            continue;
        }
        let Ok(content) = repo.read_file_to_string(&rel_path) else {
            files_skipped += 1;
            continue;
        };
        files_scanned += 1;

        for (idx, raw_line) in content.lines().enumerate() {
            if matches.len() >= MAX_VARIANT_MATCHES {
                break;
            }
            let line = bounded_line(raw_line);
            if is_comment_only_line(line) {
                continue;
            }
            if let Some(matched_pattern) = match_variant_line(sink_kind, line, &custom_anchors) {
                let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
                let is_origin = rel_path == parsed_rule.metadata.source_file
                    && line_no == parsed_rule.metadata.source_line;
                matches.push(VariantMatch {
                    rule_id: parsed_rule.id.clone(),
                    file_path: rel_path.clone(),
                    line: line_no,
                    sink_kind,
                    is_origin,
                    matched_pattern,
                    snippet: truncate_utf8(line.trim(), MAX_SNIPPET_BYTES).to_string(),
                });
            }
        }
    }

    matches.sort_by(|a, b| {
        a.is_origin
            .cmp(&b.is_origin)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line.cmp(&b.line))
    });

    let origin_matches = matches.iter().filter(|m| m.is_origin).count();
    let variant_matches = matches.len().saturating_sub(origin_matches);

    Ok(VariantSweepReport {
        rule_id: parsed_rule.id.clone(),
        sink_kind,
        files_scanned,
        files_skipped,
        origin_matches,
        variant_matches,
        matches,
    })
}

fn file_matches_opengrep_languages(rel_path: &str, languages: &[String]) -> bool {
    let ext = file_extension_lower(rel_path);
    for lang in languages {
        let matched = match lang.as_str() {
            "typescript" => matches!(ext.as_str(), "ts" | "tsx"),
            "javascript" => matches!(ext.as_str(), "js" | "jsx" | "mjs" | "cjs"),
            "python" => ext == "py",
            "rust" => ext == "rs",
            "go" => ext == "go",
            "java" => ext == "java",
            "kotlin" => ext == "kt",
            "generic" => matches!(
                ext.as_str(),
                "ts" | "tsx" | "js" | "jsx" | "py" | "rs" | "go" | "java" | "kt" | "rb" | "php"
            ),
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

fn is_comment_only_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
}

fn match_variant_line(
    sink_kind: VariantSinkKind,
    line: &str,
    custom_anchors: &[String],
) -> Option<String> {
    match sink_kind {
        VariantSinkKind::SqlInjection => {
            line_has_sql_injection_sink(line).then(|| "sql-dynamic-interpolation".to_string())
        }
        VariantSinkKind::ShellCommandInjection => {
            line_has_shell_injection_sink(line).then(|| "shell-dynamic-exec".to_string())
        }
        VariantSinkKind::SsrfFetch => {
            line_has_ssrf_sink(line).then(|| "ssrf-dynamic-fetch".to_string())
        }
        VariantSinkKind::UnsafeDeserialization => {
            line_has_deserialization_sink(line).then(|| "unsafe-deserialization".to_string())
        }
        VariantSinkKind::MissingAuthMiddleware => line_has_unauthenticated_sensitive_route(line)
            .then(|| "missing-auth-middleware".to_string()),
        VariantSinkKind::CustomSnippet => {
            if !custom_anchors.is_empty() && custom_anchors.iter().all(|tok| line.contains(tok)) {
                Some(format!("custom-anchors({})", custom_anchors.join(",")))
            } else {
                None
            }
        }
    }
}

fn line_has_sql_injection_sink(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let has_sql_stmt = (lower.contains("select ") && lower.contains(" from "))
        || lower.contains("insert into ")
        || (lower.contains("update ") && lower.contains(" set "))
        || lower.contains("delete from ");
    let has_sql_call = lower.contains(".query(")
        || lower.contains(".queryraw(")
        || lower.contains(".query_raw(")
        || lower.contains(".execute(")
        || lower.contains(".executequery(")
        || lower.contains(".executeupdate(")
        || lower.contains("sqlx::query(")
        || lower.contains("db.query(")
        || lower.contains("db.exec(");

    if !has_sql_stmt && !has_sql_call {
        return false;
    }

    // Dynamic interpolation / concatenation indicators (parameterized `$1` / `?` / `%s` tuple args do NOT match).
    let has_template_interp = line.contains('`') && line.contains("${");
    let has_fstring = has_python_fstring_prefix(line) && line.contains('{');
    let has_format_call = lower.contains("format!(")
        || lower.contains("fmt.sprintf(")
        || lower.contains("string.format(")
        || lower.contains(".format(");
    let has_string_concat = has_quoted_string_plus_concat(line);
    let has_python_percent_format = line.contains("\" % ")
        || line.contains("' % ")
        || line.contains("\"%")
        || line.contains("'%");

    if has_template_interp
        || has_fstring
        || has_format_call
        || has_string_concat
        || has_python_percent_format
    {
        return true;
    }
    false
}

fn has_quoted_string_plus_concat(line: &str) -> bool {
    // True when `+` appears adjacent to a quoted literal or variable alongside SQL string quotes.
    if !line.contains('+') {
        return false;
    }
    let has_quote = line.contains('"') || line.contains('\'') || line.contains('`');
    if !has_quote {
        return false;
    }
    // Reject `+= 1` or numeric increments without string quotes adjacent to SQL terms.
    line.contains("\" +")
        || line.contains("+ \"")
        || line.contains("'+")
        || line.contains("' +")
        || line.contains("+ '")
        || line.contains("\"+")
}

fn has_python_fstring_prefix(line: &str) -> bool {
    let bytes = line.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let single_f = i >= 1
                && matches!(bytes[i - 1], b'f' | b'F')
                && (i == 1 || !is_ident(bytes[i - 2]));
            let combo_rf = i >= 2
                && ((matches!(bytes[i - 2], b'r' | b'R') && matches!(bytes[i - 1], b'f' | b'F'))
                    || (matches!(bytes[i - 2], b'f' | b'F')
                        && matches!(bytes[i - 1], b'r' | b'R')))
                && (i == 2 || !is_ident(bytes[i - 3]));
            if single_f || combo_rf {
                return true;
            }
            in_quote = Some(b);
        }
        i += 1;
    }
    false
}

fn line_has_shell_injection_sink(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let has_shell_call = lower.contains("exec(")
        || lower.contains("execsync(")
        || lower.contains("os.system(")
        || lower.contains("os.popen(")
        || lower.contains("subprocess.run(")
        || lower.contains("subprocess.popen(")
        || lower.contains("subprocess.call(")
        || lower.contains("command::new(\"sh\"")
        || lower.contains("command::new(\"/bin/sh\"")
        || lower.contains("command::new(\"bash\"")
        || lower.contains("exec.command(\"sh\"")
        || lower.contains("exec.command(\"bash\"")
        || lower.contains("runtime.getruntime().exec(");
    if !has_shell_call {
        return false;
    }
    (line.contains('`') && line.contains("${"))
        || has_quoted_string_plus_concat(line)
        || (has_python_fstring_prefix(line) && line.contains('{'))
        || lower.contains("format!(")
        || lower.contains("fmt.sprintf(")
        || lower.contains(".format(")
        || lower.contains("shell=true")
        || lower.contains("\"-c\"")
        || lower.contains("'-c'")
}

fn line_has_ssrf_sink(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let sink_tokens = [
        "fetch(",
        "axios.get(",
        "axios.post(",
        "requests.get(",
        "requests.post(",
        "urllib.request.urlopen(",
        "http.get(",
        "reqwest::get(",
    ];
    for tok in sink_tokens {
        if let Some(pos) = lower.find(tok) {
            let after = line[pos + tok.len()..].trim_start();
            // Safe if argument is a pure static quoted literal without interpolation or concatenation.
            let is_static_literal = (after.starts_with('"') || after.starts_with('\''))
                && !has_quoted_string_plus_concat(after)
                && !after.contains(".format(");
            if !is_static_literal {
                return true;
            }
        }
    }
    false
}

fn line_has_deserialization_sink(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("safe_load") || lower.contains("safeloader") {
        return false;
    }
    lower.contains("pickle.loads(")
        || lower.contains("pickle.load(")
        || lower.contains("yaml.load(")
        || lower.contains("yaml.unsafe_load(")
        || lower.contains("unserialize(")
        || lower.contains(".readobject(")
        || lower.contains("node-serialize")
        || lower.contains("new function(")
}

fn line_has_unauthenticated_sensitive_route(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let is_route_decl = lower.contains(".get(")
        || lower.contains(".post(")
        || lower.contains(".put(")
        || lower.contains(".delete(")
        || lower.contains(".route(")
        || lower.contains("@app.route(")
        || lower.contains("@router.");
    if !is_route_decl {
        return false;
    }
    let is_sensitive = lower.contains("/admin")
        || lower.contains("/internal")
        || lower.contains("/billing")
        || lower.contains("/debug")
        || lower.contains("/users");
    if !is_sensitive {
        return false;
    }
    let has_auth_guard = lower.contains("requireauth")
        || lower.contains("authenticate")
        || lower.contains("authmiddleware")
        || lower.contains("isadmin")
        || lower.contains("require_auth")
        || lower.contains("jwt")
        || lower.contains("guard")
        || lower.contains("login_required")
        || lower.contains("preauthorize")
        || lower.contains("depends(");
    !has_auth_guard
}

fn extract_custom_rule_anchors(rule: &OpengrepRuleSpec) -> Vec<String> {
    let first_pattern = rule.pattern.as_deref().or_else(|| {
        rule.pattern_either
            .as_ref()
            .and_then(|list| list.first())
            .map(|c| c.pattern.as_str())
    });
    let Some(pat) = first_pattern else {
        return Vec::new();
    };
    let mut anchors = BTreeSet::new();
    let mut current = String::new();
    for ch in pat.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '$') {
            current.push(ch);
        } else {
            push_anchor_token(&mut anchors, &current);
            current.clear();
        }
    }
    push_anchor_token(&mut anchors, &current);
    anchors.into_iter().take(4).collect()
}

fn push_anchor_token(anchors: &mut BTreeSet<String>, token: &str) {
    let clean = token.trim_matches('.');
    if clean.len() < 3 || clean.starts_with('$') || clean.contains("...") {
        return;
    }
    anchors.insert(clean.to_string());
}

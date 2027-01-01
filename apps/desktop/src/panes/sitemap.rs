//! Target › Site map: the origin → path tree built from recorded traffic, the requests of the
//! chosen branch, and the chosen request and its response. A row menu adds a branch to scope or
//! takes it out (through Target › Scope's save path), copies its URLs, expands it, and deletes a
//! host's recorded requests. Each host shows its issue count, which opens Issues on that host.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use domain::store::DeletedTraffic;
use domain::store::MimeClass;
use domain::{EventKind, TrafficScheme, TrafficTool, WorkspaceEvent};
use policy::{ScopeProtocol, ScopeRuleKind, ScopeRuleSpec};
use weft::kit::{ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{
    Act, Align, Builtin, ContextEvent, Cursor, Cx, El, Role, Strings, TextAlign, col, el, icon,
    list, row,
};

use crate::App;
use crate::host::Host;
use crate::panes::editor::pair::{self, Half, Pair, Which};
use crate::panes::history::HistoryDetail;
use crate::panes::history::actions::Deleted;
use crate::panes::message::{self, MenuKind, Message};
use crate::panes::refresh::{Due, Refresh};
use crate::panes::{Pane, history, issues, repeater, scope};
use ui::theme;
use ui::{self, FadeScroll, Kind, Tokens, grid, space};

mod js;

const TOOLBAR: &str = "sitemap-toolbar";
const SOURCE: &str = "Site map";
const FILTER_PANEL_W: f32 = 300.0;
/// The tree's request count column.
const COUNT_W: f32 = 40.0;
/// The least width the requests and their pair keep beside the tree.
const REQUESTS_LEAST_W: f32 = 440.0;
/// The tree's starting width beside the requests, and height above them when narrow.
const TREE_W: f32 = 320.0;
const TREE_H: f32 = 200.0;
/// The tree's title strip, which the delete panel hangs from.
const TREE_STRIP: &str = "sitemap-tree-strip";
/// The deepest level the tree indents: a path nested deeper keeps this indent, so the label
/// and the chevron of a row never run out of room beside the count.
const INDENT_LEVELS: usize = 8;

/// A row's start inset: one step per level of depth, up to [`INDENT_LEVELS`].
fn indent_of(inset: f32, depth: usize) -> f32 {
    inset + depth.min(INDENT_LEVELS) as f32 * space::LG
}

fn record_scheme(scheme: TrafficScheme, host: &str) -> &'static str {
    match scheme {
        TrafficScheme::Https => "https",
        TrafficScheme::Http => "http",
        TrafficScheme::Unknown if host.ends_with(":443") => "https",
        TrafficScheme::Unknown => "http",
    }
}

/// The stored schemes (`""` for none) of the requests [`record_scheme`] files under
/// `scheme://host_port`.
fn origin_schemes(scheme: &'static str, host_port: &str) -> Vec<&'static str> {
    if (scheme == "https") == host_port.ends_with(":443") {
        vec![scheme, ""]
    } else {
        vec![scheme]
    }
}

fn tool_label<'c>(cx: &'c Cx, tool: TrafficTool) -> &'c str {
    match tool {
        TrafficTool::Proxy => "Proxy",
        TrafficTool::Repeater => "Repeater",
        TrafficTool::Intruder => "Intruder",
        TrafficTool::Scanner => "Scanner",
        TrafficTool::Crawler => "Crawler",
        TrafficTool::Sequencer => "Sequencer",
        TrafficTool::Discovery => "Discovery",
        TrafficTool::Import => "Import",
        TrafficTool::Agent => "Agent",
        TrafficTool::Authz => "Authz",
        TrafficTool::Login => "Login",
        TrafficTool::Script => "Script",
        TrafficTool::Unknown => cx.text("sitemap.tool.unknown"),
    }
}

/// One recorded exchange as read for the Site Map (`target_cmds::SiteMapRow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteMapRow {
    pub id: i64,
    pub timestamp_ms: i64,
    pub method: String,
    pub scheme: &'static str,
    /// `host:port` as recorded.
    pub host: String,
    /// Path with query, as recorded.
    pub path: String,
    pub status_code: u16,
    pub tool: TrafficTool,
    pub in_scope: bool,
    /// Findings and passive alerts (not yet promoted) raised on this exchange.
    pub findings: u32,
    pub mime: Mime,
}

/// The response's kind, by its `Content-Type`, as the Filter popover groups it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mime {
    Html,
    Script,
    Json,
    Css,
    Image,
    Other,
}

impl Mime {
    pub const ALL: [Mime; 6] = [
        Mime::Html,
        Mime::Script,
        Mime::Json,
        Mime::Css,
        Mime::Image,
        Mime::Other,
    ];

    pub fn of(content_type: &str) -> Mime {
        let ct = content_type.to_ascii_lowercase();
        if ct.contains("html") {
            Mime::Html
        } else if ct.contains("javascript") || ct.contains("ecmascript") {
            Mime::Script
        } else if ct.contains("json") {
            Mime::Json
        } else if ct.contains("css") {
            Mime::Css
        } else if ct.starts_with("image/") {
            Mime::Image
        } else {
            Mime::Other
        }
    }

    /// Names the Filter option's element, whatever the language.
    fn slug(self) -> &'static str {
        match self {
            Mime::Html => "html",
            Mime::Script => "script",
            Mime::Json => "json",
            Mime::Css => "css",
            Mime::Image => "images",
            Mime::Other => "other",
        }
    }

    fn label<'c>(self, cx: &'c Cx) -> &'c str {
        match self {
            Mime::Html => "HTML",
            Mime::Script => "Script",
            Mime::Json => "JSON",
            Mime::Css => "CSS",
            Mime::Image => cx.text("sitemap.mime.images"),
            Mime::Other => cx.text("sitemap.mime.other"),
        }
    }
}

impl From<MimeClass> for Mime {
    /// The class History stored from the response's `Content-Type`, or its body without one.
    fn from(class: MimeClass) -> Mime {
        match class {
            MimeClass::Html => Mime::Html,
            MimeClass::Script => Mime::Script,
            MimeClass::Json => Mime::Json,
            MimeClass::Css => Mime::Css,
            MimeClass::Image => Mime::Image,
            MimeClass::Xml | MimeClass::Text | MimeClass::Other => Mime::Other,
        }
    }
}

/// A response status grouped as the Filter popover offers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusClass {
    Success,
    Redirect,
    ClientError,
    ServerError,
    NoResponse,
}

impl StatusClass {
    pub const ALL: [StatusClass; 5] = [
        StatusClass::Success,
        StatusClass::Redirect,
        StatusClass::ClientError,
        StatusClass::ServerError,
        StatusClass::NoResponse,
    ];

    pub fn of(code: u16) -> StatusClass {
        match code {
            0 => StatusClass::NoResponse,
            300..=399 => StatusClass::Redirect,
            400..=499 => StatusClass::ClientError,
            500.. => StatusClass::ServerError,
            _ => StatusClass::Success,
        }
    }

    fn key(self) -> &'static str {
        match self {
            StatusClass::Success => "2xx",
            StatusClass::Redirect => "3xx",
            StatusClass::ClientError => "4xx",
            StatusClass::ServerError => "5xx",
            StatusClass::NoResponse => "none",
        }
    }

    fn label_key(self) -> &'static str {
        match self {
            StatusClass::Success => "sitemap.status.success",
            StatusClass::Redirect => "sitemap.status.redirect",
            StatusClass::ClientError => "sitemap.status.client_error",
            StatusClass::ServerError => "sitemap.status.server_error",
            StatusClass::NoResponse => "sitemap.status.no_response",
        }
    }
}

/// What the tree shows of the recorded rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapFilter {
    pub text: String,
    pub in_scope_only: bool,
    pub hidden_status: Vec<StatusClass>,
    pub hidden_mime: Vec<Mime>,
}

impl MapFilter {
    /// How many of the popover's filters are on (the search box is not one).
    fn active(&self) -> usize {
        usize::from(self.in_scope_only) + self.hidden_status.len() + self.hidden_mime.len()
    }
}

/// One node in the origin → path tree (`siteMap.ts::SiteMapNode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteMapNode {
    /// Unique across the tree: `scheme://host:port/path`.
    pub key: String,
    pub label: String,
    pub scheme: &'static str,
    pub host_port: String,
    /// `/` for the origin itself, otherwise `/a/b` without a trailing slash.
    pub path: String,
    /// Requests recorded at exactly this path (query ignored), newest first.
    pub own_ids: Vec<i64>,
    /// Requests in this node and every descendant.
    pub request_count: usize,
    /// Status of the newest response in the subtree; 0 when none was received.
    pub latest_status: u16,
    pub latest_ts: i64,
    pub findings: u32,
    /// At least one request in the subtree is in scope.
    pub in_scope: bool,
    pub children: Vec<SiteMapNode>,
}

#[derive(Debug, Clone)]
struct VisibleNode {
    key: String,
    label: String,
    scheme: &'static str,
    host_port: String,
    path: String,
    depth: usize,
    has_children: bool,
    request_count: usize,
    findings: u32,
    in_scope: bool,
}

// ---- Host calls --------------------------------------------------------------------------

/// What `Host::sitemap_load` returns.
#[derive(Debug, Clone)]
pub struct SiteMapData {
    pub rows: Vec<SiteMapRow>,
    /// Raised issues per host name, the set Issues › Found shows for that host
    /// (`issues::count_by_host`): a finding with no request behind it counts when its asset
    /// names the host.
    pub host_issues: HashMap<String, usize>,
}

impl Host {
    /// Load recorded site map rows (each with whether the scope holds it and the issues raised
    /// on it) and the issue count of each host.
    pub fn sitemap_load(
        &self,
    ) -> impl Future<Output = Result<SiteMapData, String>> + Send + 'static {
        let store = self.store.clone();
        let scope = Arc::clone(&self.scope);
        async move {
            let operator_scope = scope.lock().await.for_operator();
            tokio::task::spawn_blocking(move || {
                let traffic = store.list_site_exchanges().map_err(|e| e.to_string())?;
                let found = store.list_findings().map_err(|e| e.to_string())?;
                let alerts = store.all_passive_alerts().map_err(|e| e.to_string())?;
                let mut findings: HashMap<i64, u32> = HashMap::new();
                for id in found.iter().filter_map(|f| f.traffic_id) {
                    *findings.entry(id).or_default() += 1;
                }
                // A promoted alert is counted once, as its finding.
                for alert in &alerts {
                    if let (Some(id), None) = (alert.traffic_id, &alert.promoted_finding_id) {
                        *findings.entry(id).or_default() += 1;
                    }
                }
                let host_issues = issues::count_by_host(&issues::raised_of(found, alerts));
                let rows = traffic
                    .into_iter()
                    .map(|record| {
                        let scheme = record_scheme(record.scheme, &record.host);
                        let url = format!("{scheme}://{}{}", record.host, record.path);
                        SiteMapRow {
                            in_scope: operator_scope.url_in_scope(&url),
                            findings: findings.get(&record.id).copied().unwrap_or(0),
                            scheme,
                            id: record.id,
                            timestamp_ms: record.timestamp_ms,
                            method: record.method,
                            host: record.host,
                            path: record.path,
                            status_code: record.status_code,
                            tool: record.tool,
                            mime: record.mime_type.map_or(Mime::Other, Mime::from),
                        }
                    })
                    .collect();
                Ok(SiteMapData { rows, host_issues })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

// ---- Pure tree & scope helpers -----------------------------------------------------------

fn split_host_port(host_port: &str) -> (&str, Option<u16>) {
    if let Some(rest) = host_port.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let hostname = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        return (hostname, port);
    }
    if let Some((h, p)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h, Some(port));
    }
    (host_port, None)
}

fn default_port(scheme: &str) -> u16 {
    if scheme == "https" { 443 } else { 80 }
}

/// Origin as shown to the operator: the port only when it is not the scheme default.
pub fn origin_label(scheme: &str, host_port: &str) -> String {
    let (hostname, port) = split_host_port(host_port);
    let host = if hostname.contains(':') {
        format!("[{hostname}]")
    } else {
        hostname.to_string()
    };
    match port {
        Some(p) if p != default_port(scheme) => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    }
}

pub fn node_url(scheme: &str, host_port: &str, path: &str) -> String {
    format!("{}{path}", origin_label(scheme, host_port))
}

fn path_segments(path: &str) -> Vec<&str> {
    let base = path.split(['?', '#']).next().unwrap_or(path);
    base.split('/').filter(|s| !s.is_empty()).collect()
}

fn row_matches(row: &SiteMapRow, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let full = format!("{}{}", origin_label(row.scheme, &row.host), row.path).to_ascii_lowercase();
    full.contains(needle)
        || row.method.eq_ignore_ascii_case(needle)
        || row.status_code.to_string() == needle
}

fn new_node(scheme: &'static str, host_port: &str, path: String, label: String) -> SiteMapNode {
    SiteMapNode {
        key: format!("{scheme}://{host_port}{path}"),
        label,
        scheme,
        host_port: host_port.to_string(),
        path,
        own_ids: Vec::new(),
        request_count: 0,
        latest_status: 0,
        latest_ts: i64::MIN,
        findings: 0,
        in_scope: false,
        children: Vec::new(),
    }
}

fn absorb(node: &mut SiteMapNode, row: &SiteMapRow) {
    node.request_count += 1;
    node.findings += row.findings;
    node.in_scope |= row.in_scope;
    if row.timestamp_ms > node.latest_ts {
        node.latest_ts = row.timestamp_ms;
        node.latest_status = row.status_code;
    }
}

/// The order of a node's children: by label, ignoring case, then by case.
fn label_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
        .then_with(|| a.cmp(b))
}

fn sort_tree(nodes: &mut [SiteMapNode]) {
    nodes.sort_by(|a, b| label_order(&a.label, &b.label));
    for node in nodes {
        node.own_ids.sort_by(|a, b| b.cmp(a));
        sort_tree(&mut node.children);
    }
}

/// Whether the filter shows `row`; `needle` is its text, trimmed and lower case.
fn keeps(row: &SiteMapRow, filter: &MapFilter, needle: &str) -> bool {
    !((filter.in_scope_only && !row.in_scope)
        || filter
            .hidden_status
            .contains(&StatusClass::of(row.status_code))
        || filter.hidden_mime.contains(&row.mime)
        || !row_matches(row, needle))
}

/// Puts `row` in the tree as `build_site_map` would have, every node staying in its place in
/// the order: the work of one new exchange, not of all of them.
fn insert_row(origins: &mut Vec<SiteMapNode>, row: &SiteMapRow) {
    fn child<'a>(
        nodes: &'a mut Vec<SiteMapNode>,
        make: impl FnOnce() -> SiteMapNode,
        label: &str,
    ) -> &'a mut SiteMapNode {
        let at = match nodes.binary_search_by(|n| label_order(&n.label, label)) {
            Ok(at) => at,
            Err(at) => {
                nodes.insert(at, make());
                at
            }
        };
        &mut nodes[at]
    }
    let at = match origins
        .iter()
        .position(|o| o.scheme == row.scheme && o.host_port == row.host)
    {
        Some(at) => at,
        None => {
            let label = origin_label(row.scheme, &row.host);
            // After the origins of the same label, as a stable sort leaves them.
            let at = origins.partition_point(|o| label_order(&o.label, &label).is_le());
            origins.insert(at, new_node(row.scheme, &row.host, "/".to_string(), label));
            at
        }
    };
    let mut current = &mut origins[at];
    absorb(current, row);
    let mut path = String::new();
    for seg in path_segments(&row.path) {
        path.push('/');
        path.push_str(seg);
        current = child(
            &mut current.children,
            || new_node(row.scheme, &row.host, path.clone(), seg.to_string()),
            seg,
        );
        absorb(current, row);
    }
    let at = current.own_ids.partition_point(|&id| id > row.id);
    current.own_ids.insert(at, row.id);
}

/// Works the counts of the nodes on `row`'s path out again from the rows they hold, after
/// the row changed (its status came, a finding was raised on it).
fn refresh_path(
    origins: &mut [SiteMapNode],
    row: &SiteMapRow,
    rows: &[SiteMapRow],
    by_id: &HashMap<i64, usize>,
) {
    fn refresh(
        node: &mut SiteMapNode,
        segs: &[&str],
        rows: &[SiteMapRow],
        by_id: &HashMap<i64, usize>,
    ) {
        if let Some((seg, rest)) = segs.split_first()
            && let Some(c) = node.children.iter_mut().find(|c| c.label == *seg)
        {
            refresh(c, rest, rows, by_id);
        }
        node.request_count = node.own_ids.len();
        node.findings = 0;
        node.in_scope = false;
        node.latest_ts = i64::MIN;
        node.latest_status = 0;
        for r in node
            .own_ids
            .iter()
            .filter_map(|id| by_id.get(id).and_then(|&i| rows.get(i)))
        {
            node.findings += r.findings;
            node.in_scope |= r.in_scope;
            if r.timestamp_ms > node.latest_ts {
                node.latest_ts = r.timestamp_ms;
                node.latest_status = r.status_code;
            }
        }
        for c in &node.children {
            node.request_count += c.request_count;
            node.findings += c.findings;
            node.in_scope |= c.in_scope;
            if c.latest_ts > node.latest_ts {
                node.latest_ts = c.latest_ts;
                node.latest_status = c.latest_status;
            }
        }
    }
    if let Some(origin) = origins
        .iter_mut()
        .find(|o| o.scheme == row.scheme && o.host_port == row.host)
    {
        let segs = path_segments(&row.path);
        refresh(origin, &segs, rows, by_id);
    }
}

/// Build the origin → path tree from recorded exchanges, filtering before counting.
pub fn build_site_map(rows: &[SiteMapRow], filter: &MapFilter) -> Vec<SiteMapNode> {
    let needle = filter.text.trim().to_ascii_lowercase();
    let mut origins: Vec<SiteMapNode> = Vec::new();
    let mut origin_idx: HashMap<String, usize> = HashMap::new();
    // Where each node below an origin stands among its parent's children, by its key: a folder
    // may hold a hundred thousand of them.
    let mut child_idx: HashMap<String, usize> = HashMap::new();

    for row in rows {
        if !keeps(row, filter, &needle) {
            continue;
        }
        let origin_key = format!("{}://{}", row.scheme, row.host);
        let idx = if let Some(&i) = origin_idx.get(&origin_key) {
            i
        } else {
            let i = origins.len();
            origins.push(new_node(
                row.scheme,
                &row.host,
                "/".to_string(),
                origin_label(row.scheme, &row.host),
            ));
            origin_idx.insert(origin_key, i);
            i
        };
        let origin = &mut origins[idx];
        absorb(origin, row);

        let mut current = origin;
        let mut path = String::new();
        for seg in path_segments(&row.path) {
            path.push('/');
            path.push_str(seg);
            let key = format!("{}://{}{path}", row.scheme, row.host);
            let pos = *child_idx.entry(key).or_insert_with(|| {
                current.children.push(new_node(
                    row.scheme,
                    &row.host,
                    path.clone(),
                    seg.to_string(),
                ));
                current.children.len() - 1
            });
            current = &mut current.children[pos];
            absorb(current, row);
        }
        current.own_ids.push(row.id);
    }

    sort_tree(&mut origins);
    origins
}

fn find_node<'a>(nodes: &'a [SiteMapNode], key: &str) -> Option<&'a SiteMapNode> {
    for node in nodes {
        if node.key == key {
            return Some(node);
        }
        if let Some(found) = find_node(&node.children, key) {
            return Some(found);
        }
    }
    None
}

/// The distinct URLs of the rows in `ids`, in that order (Copy URLs).
fn urls_of(rows: &[SiteMapRow], by_id: &HashMap<i64, usize>, ids: &[i64]) -> Vec<String> {
    let mut seen = HashSet::new();
    ids.iter()
        .filter_map(|id| by_id.get(id).and_then(|&i| rows.get(i)))
        .map(|r| node_url(r.scheme, &r.host, &r.path))
        .filter(|u| seen.insert(u.clone()))
        .collect()
}

/// The keys of `node` and every folder under it (Expand branch).
fn branch_keys(node: &SiteMapNode, out: &mut Vec<String>) {
    if !node.children.is_empty() {
        out.push(node.key.clone());
    }
    for child in &node.children {
        branch_keys(child, out);
    }
}

/// Every request id in `node`'s subtree, newest first.
pub fn subtree_ids(node: &SiteMapNode) -> Vec<i64> {
    fn walk(n: &SiteMapNode, out: &mut Vec<i64>) {
        out.extend_from_slice(&n.own_ids);
        for child in &n.children {
            walk(child, out);
        }
    }
    let mut ids = Vec::new();
    walk(node, &mut ids);
    ids.sort_by(|a, b| b.cmp(a));
    ids
}

/// The rows the tree shows: children of expanded nodes (all of them while `filtering`). With
/// `hide_empty`, a folder with no requests of its own and one child folds into that child
/// ("api/v1").
fn flatten_visible(
    nodes: &[SiteMapNode],
    expanded: &HashSet<String>,
    filtering: bool,
    hide_empty: bool,
) -> Vec<VisibleNode> {
    fn walk(
        nodes: &[SiteMapNode],
        depth: usize,
        expanded: &HashSet<String>,
        flags: (bool, bool),
        out: &mut Vec<VisibleNode>,
    ) {
        let (filtering, hide_empty) = flags;
        for first in nodes {
            let mut node = first;
            let mut label = node.label.clone();
            while hide_empty && depth > 0 && node.own_ids.is_empty() && node.children.len() == 1 {
                node = &node.children[0];
                label.push('/');
                label.push_str(&node.label);
            }
            out.push(VisibleNode {
                key: node.key.clone(),
                label,
                scheme: node.scheme,
                host_port: node.host_port.clone(),
                path: node.path.clone(),
                depth,
                has_children: !node.children.is_empty(),
                request_count: node.request_count,
                findings: node.findings,
                in_scope: node.in_scope,
            });
            if filtering || expanded.contains(&node.key) {
                walk(&node.children, depth + 1, expanded, flags, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(nodes, 0, expanded, (filtering, hide_empty), &mut out);
    out
}

fn escape_regex(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        if matches!(
            ch,
            '\\' | '^' | '$' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Scope rule covering a node's origin, or (with `with_path`) the node's path and everything below it.
pub fn scope_rule_for_node(
    scheme: &str,
    host_port: &str,
    path: &str,
    kind: ScopeRuleKind,
    with_path: bool,
) -> ScopeRuleSpec {
    let (hostname, port) = split_host_port(host_port);
    let protocol = match scheme {
        "https" => ScopeProtocol::Https,
        "http" => ScopeProtocol::Http,
        _ => ScopeProtocol::Any,
    };
    ScopeRuleSpec {
        kind,
        enabled: true,
        protocol,
        host: hostname.to_string(),
        host_regex: false,
        port: Some(port.unwrap_or_else(|| default_port(scheme))),
        path: if with_path && path != "/" {
            format!("{}(?:/|$)", escape_regex(path))
        } else {
            String::new()
        },
    }
}

fn same_target(a: &ScopeRuleSpec, b: &ScopeRuleSpec) -> bool {
    a.protocol == b.protocol
        && a.host.eq_ignore_ascii_case(&b.host)
        && a.host_regex == b.host_regex
        && a.port == b.port
        && a.path == b.path
}

/// Add `rule` to scope (include) or take it out (exclude). Drops the opposite rule for the same
/// target first so toggling a node back and forth never piles up redundant rules.
pub fn apply_node_rule(rules: &[ScopeRuleSpec], rule: ScopeRuleSpec) -> Vec<ScopeRuleSpec> {
    let opposite = match rule.kind {
        ScopeRuleKind::Include => ScopeRuleKind::Exclude,
        ScopeRuleKind::Exclude => ScopeRuleKind::Include,
    };
    let mut kept: Vec<ScopeRuleSpec> = rules
        .iter()
        .filter(|r| !(r.kind == opposite && same_target(r, &rule)))
        .cloned()
        .collect();
    if !kept
        .iter()
        .any(|r| r.kind == rule.kind && same_target(r, &rule))
    {
        kept.push(rule);
    }
    kept
}

/// HTTPQL query selecting the node's requests in HTTP History (`siteMap.ts::historyQueryForNode`).
pub fn history_query_for_node(host_port: &str, path: &str) -> String {
    let quote = |value: &str| {
        if value.contains('"') {
            format!("'{value}'")
        } else {
            format!("\"{value}\"")
        }
    };
    let host = format!("req.host = {}", quote(host_port));
    if path == "/" || (path.contains('"') && path.contains('\'')) {
        return host;
    }
    format!("{host} AND req.path = {}", quote(path))
}

// ---- Pane state --------------------------------------------------------------------------

/// What the part beside the tree shows of the chosen node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Section {
    #[default]
    Requests,
    Javascript,
}

/// The popover panel open, at most one.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Panel {
    Filter,
    /// Delete the recorded requests of this origin node (its key).
    Delete(String),
}

/// What the message menu was opened on.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MenuTarget {
    Node(String),
    Request(i64),
}

/// The chosen exchange's request and response, as read.
enum Exchange {
    Loading(i64),
    Failed(i64, String),
    Read(Box<HistoryDetail>),
}

impl Exchange {
    fn id(&self) -> i64 {
        match self {
            Exchange::Loading(id) | Exchange::Failed(id, _) => *id,
            Exchange::Read(d) => d.detail.record.id,
        }
    }
}

pub struct State {
    section: Section,
    js: js::State,
    rows: Vec<SiteMapRow>,
    rows_by_id: HashMap<i64, usize>,
    /// Issues per host name, as Issues › Found counts them.
    host_issues: HashMap<String, usize>,
    tree: Vec<SiteMapNode>,
    visible: Rc<[VisibleNode]>,
    expanded: HashSet<String>,
    selected_key: Option<String>,
    selected_exchange: Option<i64>,
    filter: MapFilter,
    hide_empty: bool,
    panel: Option<Panel>,
    deleting: bool,
    loaded: bool,
    loading: bool,
    load_error: Option<String>,
    pending_reload: bool,
    /// An exchange another pane asked to show, until the rows hold it.
    reveal: Option<i64>,
    pub(crate) refresh: Refresh,
    exchange: Option<Exchange>,
    /// Moves whenever `exchange` is replaced, for the pair's memoised lines.
    exchange_rev: u64,
    /// The shared message pair under the requests, shown while a request is chosen.
    pub pair: pair::State,
    request_menu: ContextMenuModel,
    response_menu: ContextMenuModel,
    /// The tree's share of the body (beside the rest, over it when the pane is narrow), and
    /// the share of the rest the requests take.
    tree_split: ui::SplitState,
    requests_ratio: ui::SplitState,
    menu: ContextMenuModel,
    menu_target: Option<MenuTarget>,
    /// How many times the tree was built whole.
    #[cfg(test)]
    builds: u32,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::default(),
            js: js::State::default(),
            rows: Vec::new(),
            rows_by_id: HashMap::new(),
            host_issues: HashMap::new(),
            tree: Vec::new(),
            visible: Rc::from([]),
            expanded: HashSet::new(),
            selected_key: None,
            selected_exchange: None,
            filter: MapFilter::default(),
            hide_empty: false,
            panel: None,
            deleting: false,
            loaded: false,
            loading: false,
            load_error: None,
            pending_reload: false,
            reveal: None,
            refresh: Refresh::default(),
            exchange: None,
            exchange_rev: 0,
            pair: pair::State::default(),
            request_menu: ContextMenuModel::new(),
            response_menu: ContextMenuModel::new(),
            tree_split: ui::SplitState::default(),
            requests_ratio: ui::SplitState::new(0.45),
            menu: ContextMenuModel::new(),
            menu_target: None,
            #[cfg(test)]
            builds: 0,
        }
    }
}

impl State {
    /// Takes the rows a read returned. When the rows held are all still there and only the
    /// new ones and the answers to old ones differ (a status that came), the tree is brought
    /// up to date for those rows alone; any other change builds it again.
    fn apply_rows(&mut self, rows: Vec<SiteMapRow>) {
        let needle = self.filter.text.trim().to_ascii_lowercase();
        let mut known = 0;
        let mut changed = Vec::new();
        let mut fresh = Vec::new();
        let mut same_shape = !self.rows.is_empty();
        for (at, r) in rows.iter().enumerate() {
            let Some(&i) = self.rows_by_id.get(&r.id) else {
                fresh.push(at);
                continue;
            };
            known += 1;
            let old = &self.rows[i];
            if old == r {
                continue;
            }
            same_shape &= old.method == r.method
                && old.scheme == r.scheme
                && old.host == r.host
                && old.path == r.path
                && keeps(old, &self.filter, &needle) == keeps(r, &self.filter, &needle);
            changed.push((i, at));
        }
        if !same_shape || known != self.rows.len() {
            self.rows_by_id = rows.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
            self.rows = rows;
            self.rebuild_tree();
            return;
        }
        let mut rows: Vec<Option<SiteMapRow>> = rows.into_iter().map(Some).collect();
        let mut touched = Vec::new();
        for (i, at) in changed {
            if let Some(r) = rows[at].take() {
                self.rows[i] = r;
                touched.push(i);
            }
        }
        for at in fresh {
            if let Some(r) = rows[at].take() {
                self.rows_by_id.insert(r.id, self.rows.len());
                if keeps(&r, &self.filter, &needle) {
                    insert_row(&mut self.tree, &r);
                }
                self.rows.push(r);
            }
        }
        for i in touched {
            let r = &self.rows[i];
            if keeps(r, &self.filter, &needle) {
                refresh_path(&mut self.tree, r, &self.rows, &self.rows_by_id);
            }
        }
        self.rebuild_visible();
    }

    fn rebuild_tree(&mut self) {
        #[cfg(test)]
        {
            self.builds += 1;
        }
        self.tree = build_site_map(&self.rows, &self.filter);
        self.rebuild_visible();
    }

    fn rebuild_visible(&mut self) {
        let filtering = !self.filter.text.trim().is_empty();
        self.visible = Rc::from(flatten_visible(
            &self.tree,
            &self.expanded,
            filtering,
            self.hide_empty,
        ));
        if let Some(sel) = &self.selected_key
            && !self.visible.iter().any(|v| &v.key == sel)
        {
            self.selected_key = None;
            self.selected_exchange = None;
        }
    }

    /// Chooses the folder of exchange `id` and the exchange, opening what is above it. A filter
    /// that hides it is cleared. `false` when no row is that exchange.
    fn choose_exchange(&mut self, id: i64) -> bool {
        let Some(row) = self.rows_by_id.get(&id).and_then(|&i| self.rows.get(i)) else {
            return false;
        };
        let needle = self.filter.text.trim().to_ascii_lowercase();
        let hidden = !keeps(row, &self.filter, &needle);
        let origin = format!("{}://{}", row.scheme, row.host);
        let mut key = format!("{origin}/");
        let mut path = String::new();
        for seg in path_segments(&row.path) {
            self.expanded.insert(std::mem::take(&mut key));
            path.push('/');
            path.push_str(seg);
            key = format!("{origin}{path}");
        }
        self.section = Section::default();
        self.selected_key = Some(key);
        if hidden {
            self.filter = MapFilter::default();
            self.rebuild_tree();
        } else {
            self.rebuild_visible();
        }
        self.selected_exchange = self.selected_key.is_some().then_some(id);
        true
    }

    fn on_javascript(&self) -> bool {
        self.section == Section::Javascript
    }

    /// The chosen node's host, as `scheme://host[:port]`.
    fn selected_origin(&self) -> Option<String> {
        self.selected_node()
            .map(|n| origin_label(n.scheme, &n.host_port))
    }

    fn selected_node(&self) -> Option<&SiteMapNode> {
        let key = self.selected_key.as_deref()?;
        find_node(&self.tree, key)
    }

    fn selected_requests(&self) -> Vec<SiteMapRow> {
        let Some(node) = self.selected_node() else {
            return Vec::new();
        };
        subtree_ids(node)
            .into_iter()
            .filter_map(|id| self.rows_by_id.get(&id).and_then(|&i| self.rows.get(i)))
            .cloned()
            .collect()
    }

    /// The request the operator picked in the chosen branch; the pair shows it. None until a
    /// row is chosen.
    pub(super) fn chosen_exchange(&self) -> Option<i64> {
        if self.on_javascript() {
            self.selected_node()?;
            return self.js.exchange();
        }
        let id = self.selected_exchange?;
        subtree_ids(self.selected_node()?)
            .contains(&id)
            .then_some(id)
    }
}

// ---- Lifecycle & actions -----------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.sitemap.loaded && !app.sitemap.loading {
        pair::load_wrap(app, |s| &mut s.sitemap.pair);
        reload(app);
    } else if app.sitemap.refresh.opened() {
        read_again(app);
    }
    scope::ensure_loaded(app);
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if matches!(
        ev.kind,
        EventKind::TrafficExchangeCaptured | EventKind::AssetUpdated
    ) {
        on_lag(app);
    }
}

/// What an event that outdates the map does: read it again at once, a little later, or when
/// it is next on screen (`panes::refresh`).
pub fn on_lag(app: &mut App) {
    if !app.sitemap.loaded {
        return;
    }
    match app
        .sitemap
        .refresh
        .outdated(app.pane_visible(Pane::SiteMap))
    {
        Due::Now => read_again(app),
        Due::Later(wait) => app.later(wait, |app, _| read_again(app)),
        Due::Never => {}
    }
}

/// Opens the map on exchange `id`, in its folder.
pub fn reveal(app: &mut App, act: &mut Act, id: i64) {
    app.open_pane(act, Pane::SiteMap);
    if app.sitemap.choose_exchange(id) {
        load_chosen(app);
    } else {
        app.sitemap.reveal = Some(id);
        read_again(app);
    }
}

fn read_again(app: &mut App) {
    if app.sitemap.loading {
        app.sitemap.pending_reload = true;
    } else {
        reload(app);
    }
}

fn reload(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.sitemap.loading = true;
    app.sitemap.pending_reload = false;
    app.sitemap.refresh.started();
    app.spawn(host.sitemap_load(), |app, _, result| {
        app.sitemap.loading = false;
        app.sitemap.loaded = true;
        match result {
            Ok(SiteMapData { rows, host_issues }) => {
                let s = &mut app.sitemap;
                s.load_error = None;
                s.host_issues = host_issues;
                s.apply_rows(rows);
                if let Some(id) = s.reveal.take() {
                    s.choose_exchange(id);
                }
                load_chosen(app);
                js::refresh(app);
            }
            Err(e) => {
                app.sitemap.load_error = Some(e);
                app.read_failed();
            }
        }
        if app.sitemap.pending_reload {
            app.sitemap.pending_reload = false;
            on_lag(app);
        }
    });
}

fn change_node_scope(
    app: &mut App,
    scheme: &str,
    host_port: &str,
    path: &str,
    kind: ScopeRuleKind,
    with_path: bool,
) {
    let rule = scope_rule_for_node(scheme, host_port, path, kind, with_path);
    let target = if with_path {
        node_url(scheme, host_port, path)
    } else {
        node_url(scheme, host_port, "/")
    };
    let notice = match kind {
        ScopeRuleKind::Include => app.format("sitemap.scope.added", &[("target", &target)]),
        ScopeRuleKind::Exclude => app.format("sitemap.scope.removed", &[("target", &target)]),
    };
    scope::edit_rules(app, move |rules| apply_node_rule(&rules, rule), notice);
}

/// Copy the distinct URLs recorded under the node keyed `key`, one per line.
fn copy_urls(app: &mut App, act: &mut Act, key: &str) {
    let s = &app.sitemap;
    let Some(node) = find_node(&s.tree, key) else {
        return;
    };
    let urls = urls_of(&s.rows, &s.rows_by_id, &subtree_ids(node));
    let n = urls.len();
    act.copy(urls.join("\n"));
    app.toast(
        Tone::Neutral,
        app.plural("sitemap.copied_urls", n as f64, &[("count", &n)]),
    );
}

/// Expand the node keyed `key` and every folder under it.
fn expand_branch(app: &mut App, key: &str) {
    let s = &mut app.sitemap;
    let Some(node) = find_node(&s.tree, key) else {
        return;
    };
    let mut keys = Vec::new();
    branch_keys(node, &mut keys);
    s.expanded.extend(keys);
    s.rebuild_visible();
}

/// What Delete host (or folder) removes.
#[derive(Debug, PartialEq, Eq)]
enum DeletePlan {
    /// Every request the tree files under this origin (scheme and `host:port`), including
    /// those older than the rows the site map loaded.
    Origin {
        host_port: String,
        schemes: Vec<&'static str>,
    },
    /// Exactly these requests: what the tree shows under a folder, or under a filtered host.
    Requests(Vec<i64>),
}

/// What Delete host (or folder) removes for the node keyed `key` under `filter`, and its name.
fn delete_plan(
    tree: &[SiteMapNode],
    filter: &MapFilter,
    key: &str,
) -> Option<(DeletePlan, String)> {
    let node = find_node(tree, key)?;
    let plan = if deletes_whole_host(node, filter) {
        DeletePlan::Origin {
            host_port: node.host_port.clone(),
            schemes: origin_schemes(node.scheme, &node.host_port),
        }
    } else {
        DeletePlan::Requests(subtree_ids(node))
    };
    Some((plan, node.label.clone()))
}

/// Whether deleting `node` under `filter` takes every request of its host: a host node with
/// nothing filtered out.
fn deletes_whole_host(node: &SiteMapNode, filter: &MapFilter) -> bool {
    node.path == "/" && filter.text.trim().is_empty() && filter.active() == 0
}

/// Carry out `plan` with History's delete: evidence stays, bodies nothing references go.
async fn run_delete(host: Arc<Host>, plan: DeletePlan) -> Result<DeletedTraffic, String> {
    match plan {
        DeletePlan::Origin { host_port, schemes } => {
            let (store, blobs) = (host.store.clone(), host.blobs.clone());
            tokio::task::spawn_blocking(move || {
                store
                    .purge_traffic_by_origin(&host_port, &schemes, &blobs)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
        DeletePlan::Requests(ids) => host.delete_traffic(ids).await,
    }
}

/// Delete the requests of the node keyed `key` (see [`DeletePlan`]), with the body blobs
/// nothing else references.
fn delete_host(app: &mut App, key: &str) {
    let Some(host) = app.host.clone() else { return };
    let Some((plan, label)) = delete_plan(&app.sitemap.tree, &app.sitemap.filter, key) else {
        return;
    };
    app.sitemap.deleting = true;
    app.spawn(run_delete(host, plan), move |app, _, result| {
        app.sitemap.deleting = false;
        app.sitemap.panel = None;
        match result {
            Ok(gone) => {
                history::actions::report_deletion(app, &gone, Deleted::Exchanges);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("sitemap.delete.failed", &[("name", &label), ("error", &e)]),
            ),
        }
        reload(app);
    });
}

/// The part beside the tree shows the chosen node's requests, or what its host's JavaScript
/// says.
fn show_section(app: &mut App, section: Section) {
    app.sitemap.section = section;
    js::refresh(app);
    load_chosen(app);
}

/// Issues › Found, showing the issues of the node's host.
fn show_issues(app: &mut App, act: &mut Act, host_port: &str) {
    let (hostname, _) = split_host_port(host_port);
    issues::show_host(app, act, hostname);
}

/// The issues raised on `host_port`'s host name, the count Issues › Found shows for it.
fn host_issue_count(s: &State, host_port: &str) -> usize {
    let (hostname, _) = split_host_port(host_port);
    s.host_issues
        .get(&hostname.to_ascii_lowercase())
        .copied()
        .unwrap_or(0)
}

fn filter_in_history(app: &mut App, act: &mut Act, host_port: String, path: String) {
    let query = history_query_for_node(&host_port, &path);
    app.open_pane(act, Pane::History);
    // As if typed into History's HTTPQL bar: the field shows what filters the rows.
    history::apply_expression(app, &query);
}

fn open_in_repeater(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.traffic_detail(id),
        move |app, act, result| match result {
            Ok(detail) => repeater::load_from_history(app, act, &detail),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("sitemap.load_failed", &[("id", &id), ("error", &e)]),
            ),
        },
    );
}

fn toggle_expand(app: &mut App, key: &str) {
    if !app.sitemap.expanded.remove(key) {
        app.sitemap.expanded.insert(key.to_string());
    }
    app.sitemap.rebuild_visible();
}

fn select_node(app: &mut App, key: String) {
    app.sitemap.selected_key = Some(key);
    app.sitemap.selected_exchange = None;
    load_chosen(app);
    js::open(app);
}

fn select_exchange(app: &mut App, id: i64) {
    app.sitemap.selected_exchange = Some(id);
    load_chosen(app);
}

/// Hide: the pair goes and no request is chosen.
fn hide_exchange(app: &mut App, _act: &mut Act) {
    app.sitemap.selected_exchange = None;
    app.sitemap.js.chosen = None;
    load_chosen(app);
}

/// Read the chosen exchange's request and response, unless they are read or being read.
fn load_chosen(app: &mut App) {
    let Some(id) = app.sitemap.chosen_exchange() else {
        app.sitemap.exchange = None;
        return;
    };
    if matches!(&app.sitemap.exchange, Some(x) if x.id() == id && !matches!(x, Exchange::Failed(..)))
    {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.sitemap.exchange = Some(Exchange::Loading(id));
    app.spawn(host.history_detail(id), move |app, _, result| {
        // A later choice wins over this read.
        if app.sitemap.exchange.as_ref().map(Exchange::id) != Some(id) {
            return;
        }
        app.sitemap.exchange_rev = app.sitemap.exchange_rev.wrapping_add(1);
        if result.is_err() {
            app.read_failed();
        }
        app.sitemap.exchange = Some(match result {
            Ok(d) => Exchange::Read(Box::new(d)),
            Err(e) => Exchange::Failed(id, e),
        });
    });
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    app.sitemap.panel = open.then_some(panel);
}

fn edit_filter(app: &mut App, f: impl FnOnce(&mut MapFilter)) {
    f(&mut app.sitemap.filter);
    app.sitemap.rebuild_tree();
    load_chosen(app);
}

fn toggle_in<T: PartialEq>(list: &mut Vec<T>, v: T) {
    if let Some(at) = list.iter().position(|x| *x == v) {
        list.remove(at);
    } else {
        list.push(v);
    }
}

// ---- Sizing helpers ----------------------------------------------------------------------

// ---- Delete and filter panels ------------------------------------------------------------

/// Delete host (or folder): what goes (see [`DeletePlan`]), asked before it does.
fn delete_dialog(app: &App, cx: &Cx, key: &str) -> Vec<El<App>> {
    let s = &app.sitemap;
    let Some(node) = find_node(&s.tree, key) else {
        return Vec::new();
    };
    let key = key.to_string();
    let title = if node.path == "/" {
        cx.text("sitemap.delete.host")
    } else {
        cx.text("sitemap.delete.folder")
    };
    let words = if deletes_whole_host(node, &s.filter) {
        cx.format("sitemap.delete.host_body", &[("name", &node.label)])
    } else {
        cx.plural(
            "sitemap.delete.folder_body",
            node.request_count as f64,
            &[("count", &node.request_count), ("name", &node.label)],
        )
    };
    // A whole host is purged; a folder is a deletion, which backups keep.
    let note = if deletes_whole_host(node, &s.filter) {
        "settings.backups.purge_note"
    } else {
        "settings.backups.keep_note"
    };
    let words = format!("{words} {}", cx.text(note));
    ui::dialog("sitemap-delete", title)
        .field(ui::text::body(cx.theme(), words).max_lines(6))
        .primary(title, move |app: &mut App, _| delete_host(app, &key))
        .primary_enabled(!s.deleting)
        .danger(true)
        .on_dismiss(|app: &mut App, _| app.sitemap.panel = None)
        .build(cx)
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let s = &app.sitemap;
    let f = &s.filter;
    let view = ui::option_list("sitemap-filter-view", cx.text("sitemap.filter.show"))
        .option(
            "sitemap-filter-in-scope",
            cx.text("sitemap.filter.in_scope"),
            cx.text("sitemap.filter.in_scope_help"),
            f.in_scope_only,
        )
        .option(
            "sitemap-filter-responded",
            cx.text("sitemap.filter.responded"),
            cx.text("sitemap.filter.responded_help"),
            f.hidden_status.contains(&StatusClass::NoResponse),
        )
        .option(
            "sitemap-filter-hide-empty",
            cx.text("sitemap.filter.hide_empty"),
            cx.text("sitemap.filter.hide_empty_help"),
            s.hide_empty,
        )
        .on_toggle(|app: &mut App, _, i, on| match i {
            0 => edit_filter(app, |f| f.in_scope_only = on),
            1 => edit_filter(app, |f| {
                f.hidden_status.retain(|c| *c != StatusClass::NoResponse);
                if on {
                    f.hidden_status.push(StatusClass::NoResponse);
                }
            }),
            _ => {
                app.sitemap.hide_empty = on;
                app.sitemap.rebuild_visible();
            }
        })
        .build(cx);
    let mut status = ui::option_list("sitemap-filter-status", cx.text("ui.status"));
    for c in StatusClass::ALL {
        status = status.option(
            format!("sitemap-filter-status-{}", c.key()),
            cx.text(c.label_key()),
            "",
            !f.hidden_status.contains(&c),
        );
    }
    let status = status
        .on_toggle(|app: &mut App, _, i, _| {
            if let Some(&c) = StatusClass::ALL.get(i) {
                edit_filter(app, |f| toggle_in(&mut f.hidden_status, c));
            }
        })
        .on_all(|app: &mut App, _, all| {
            edit_filter(app, |f| {
                f.hidden_status = if all {
                    Vec::new()
                } else {
                    StatusClass::ALL.to_vec()
                };
            });
        })
        .build(cx);
    let mut mime = ui::option_list("sitemap-filter-mime", cx.text("sitemap.filter.mime"));
    for m in Mime::ALL {
        mime = mime.option(
            format!("sitemap-filter-mime-{}", m.slug()),
            m.label(cx),
            "",
            !f.hidden_mime.contains(&m),
        );
    }
    let mime = mime
        .on_toggle(|app: &mut App, _, i, _| {
            if let Some(&m) = Mime::ALL.get(i) {
                edit_filter(app, |f| toggle_in(&mut f.hidden_mime, m));
            }
        })
        .on_all(|app: &mut App, _, all| {
            edit_filter(app, |f| {
                f.hidden_mime = if all { Vec::new() } else { Mime::ALL.to_vec() };
            });
        })
        .build(cx);
    let active = f.active() > 0 || s.hide_empty;
    ui::popover_panel(
        "sitemap-filter-panel",
        "sitemap-filter",
        cx.text("ui.filter"),
    )
    .width(FILTER_PANEL_W)
    .child(view)
    .child(status)
    .child(mime)
    .on_reset(active, |app: &mut App, _| {
        app.sitemap.hide_empty = false;
        edit_filter(app, |f| {
            *f = MapFilter {
                text: std::mem::take(&mut f.text),
                ..MapFilter::default()
            };
        });
    })
    .on_close(|app: &mut App, _| app.sitemap.panel = None)
    .build(cx)
}

// ---- Tree region -------------------------------------------------------------------------

fn tree_region(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.sitemap;

    let count = s.visible.len();
    let strip = ui::part::title_strip(
        t,
        TREE_STRIP,
        Some(cx.text("sitemap.hosts")),
        Some(&s.tree.len().to_string()),
        None,
        [],
    );

    let state = if !s.loaded && (s.loading || app.host.is_some()) {
        Some(ui::empty_state(
            cx,
            "sitemap-tree-loading",
            cx.text("sitemap.loading"),
            None,
            None,
        ))
    } else if let Some(e) = &s.load_error {
        Some(ui::empty_state(
            cx,
            "sitemap-tree-error",
            cx.text("sitemap.read_failed"),
            Some(e),
            Some(
                ui::button(
                    cx,
                    "sitemap-tree-retry",
                    cx.text("sitemap.try_again"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| reload(app))
                .build(cx),
            ),
        ))
    } else if count == 0 {
        Some(if s.rows.is_empty() {
            ui::empty_state(
                cx,
                "sitemap-tree-empty",
                cx.text("sitemap.no_traffic"),
                Some(cx.text("sitemap.no_traffic_hint")),
                None,
            )
        } else {
            let clear = ui::button(cx, "sitemap-tree-clear", cx.text("ui.clear"), Kind::Quiet)
                .on_press(|app: &mut App, _| {
                    app.sitemap.hide_empty = false;
                    edit_filter(app, |f| *f = MapFilter::default());
                })
                .build(cx);
            ui::empty_scene(
                cx,
                "sitemap-tree-empty",
                ui::Art::NoResults,
                cx.text("sitemap.no_match"),
                None,
                Some(clear),
            )
        })
    } else {
        None
    };
    if let Some(state) = state {
        return ui::part("sitemap-tree").bar(strip).body([state]).build(t);
    }

    let visible = Rc::clone(&s.visible);
    let filtering = !s.filter.text.trim().is_empty();
    let expanded = s.expanded.clone();
    let selected_key = s.selected_key.clone();

    let tree_list = list(
        "sitemap-tree-list",
        count,
        {
            let visible = Rc::clone(&visible);
            move |i| format!("sitemap-node-{}", visible[i].key)
        },
        move |app: &App, cx: &Cx, i| {
            let t = cx.theme();
            let tk = Tokens::of(t);
            let node = &visible[i];
            let is_selected = selected_key.as_deref() == Some(node.key.as_str());
            let is_expanded = filtering || expanded.contains(&node.key);
            let key_click = node.key.clone();
            let key_toggle = node.key.clone();
            let key_dbl = node.key.clone();
            let key_ctx = node.key.clone();
            let full_url = node_url(node.scheme, &node.host_port, &node.path);
            let display_label = if node.depth == 0 {
                node.label.clone()
            } else {
                format!("/{}", node.label)
            };
            let indent = indent_of(tk.inset, node.depth);
            let text_color = if node.in_scope {
                t.colors.text_body
            } else {
                t.colors.text_muted
            };

            let chevron = if node.has_children {
                row()
                    .w(tk.icon)
                    .h(tk.icon)
                    .shrink(0.0)
                    .align(Align::Center)
                    .cursor(Cursor::Pointer)
                    .label(if is_expanded {
                        cx.text("sitemap.collapse")
                    } else {
                        cx.text("sitemap.expand")
                    })
                    .on_press(move |app: &mut App| toggle_expand(app, &key_toggle))
                    .child(
                        icon(if is_expanded {
                            Builtin::ChevronDown
                        } else {
                            Builtin::ChevronRight
                        })
                        .size(tk.text.label.size)
                        .color(t.colors.text_muted)
                        .el(),
                    )
            } else {
                el().w(tk.icon).h(tk.icon).shrink(0.0)
            };

            let mut item = row()
                .key(format!("sitemap-node-{}", node.key))
                .role(Role::Row)
                .w_full()
                .h(tk.row_h)
                .pad_start(indent)
                .pad_end(tk.inset)
                .gap(tk.gap)
                .align(Align::Center)
                .cursor(Cursor::Pointer)
                .selected(is_selected)
                .hover_fill(if is_selected {
                    ui::color::selection(t)
                } else {
                    ui::color::hover(t)
                })
                .on_press(move |app: &mut App| select_node(app, key_click.clone()))
                .on_double_click(move |app: &mut App| toggle_expand(app, &key_dbl))
                .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                    if app.sitemap.selected_key.as_deref() != Some(key_ctx.as_str()) {
                        select_node(app, key_ctx.clone());
                    }
                    app.sitemap.menu_target = Some(MenuTarget::Node(key_ctx.clone()));
                    app.sitemap.menu.open_at(ev.at);
                });
            if is_selected {
                item = item.fill(ui::color::selection(t));
            }
            item = item.child(chevron);
            if node.depth == 0 && node.scheme == "https" {
                item = item.child(
                    icon(Builtin::Lock)
                        .size(tk.text.label.size)
                        .color(t.colors.text_faint)
                        .el()
                        .shrink(0.0),
                );
            }
            item = item.child(
                ui::text::data(t, display_label)
                    .color(text_color)
                    .tooltip(full_url)
                    .w(0.0)
                    .min_w(0.0)
                    .grow(1.0),
            );
            // A host shows the issues Issues › Found lists for it, and opens that list; a
            // folder shows the issues raised on its requests.
            let issues = if node.depth == 0 {
                host_issue_count(&app.sitemap, &node.host_port)
            } else {
                node.findings as usize
            };
            if issues > 0 {
                let words = cx.plural("sitemap.issues", issues as f64, &[("count", &issues)]);
                let badge = ui::text::figure(t, issues.to_string())
                    .color(t.colors.danger)
                    .shrink(0.0);
                item = item.child(if node.depth == 0 {
                    let hp = node.host_port.clone();
                    badge
                        .key(format!("sitemap-issues-{}", node.key))
                        .role(Role::Button)
                        .cursor(Cursor::Pointer)
                        .tooltip(cx.format("sitemap.issues.show", &[("issues", &words)]))
                        .on_press_with(move |app: &mut App, act| show_issues(app, act, &hp))
                } else {
                    badge.tooltip(words)
                });
            }
            item.child(
                ui::text::figure(t, node.request_count.to_string())
                    .color(t.colors.text_muted)
                    .text_align(TextAlign::End)
                    .tooltip(cx.plural(
                        "sitemap.requests.count",
                        node.request_count as f64,
                        &[("count", &node.request_count)],
                    ))
                    .w(COUNT_W)
                    .shrink(0.0),
            )
        },
    );

    ui::part("sitemap-tree")
        .bar(strip)
        .well(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "sitemap-tree-scroll", ui::Surface::Well)
                .child(tree_list.w_full()),
        )
        .build(t)
}

// ---- Requests table ----------------------------------------------------------------------

fn request_cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; 7] {
    [
        grid::Col::num("#", 64.0).drops(3),
        grid::Col::text(cx.text("ui.method"), 72.0).drops(2),
        grid::Col::fill(cx.text("ui.path"), 120.0),
        grid::Col::num(cx.text("ui.status"), 80.0).drops(4),
        grid::Col::text(cx.text("sitemap.col.tool"), 84.0).drops(5),
        grid::Col::num(cx.text("sitemap.col.issues"), 60.0).drops(6),
        // Room at the end, so the last figures stop on the inset every strip keeps.
        grid::Col::text("", 0.0),
    ]
}

/// The requests of the chosen branch, newest first, in a part of their own.
fn requests_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let s = &app.sitemap;

    // Nothing to pick in an empty tree: no prompt to pick one.
    if s.visible.is_empty() {
        return ui::part("sitemap-requests")
            .title(cx.text("sitemap.requests"))
            .build(t);
    }
    if s.selected_node().is_none() {
        return ui::part("sitemap-requests")
            .title(cx.text("sitemap.requests"))
            .body([ui::empty_state(
                cx,
                "sitemap-inspector-empty",
                cx.text("sitemap.select"),
                Some(cx.text("sitemap.select_hint")),
                None,
            )])
            .build(t);
    }
    let requests: Rc<[SiteMapRow]> = Rc::from(s.selected_requests());
    let total = requests.len();
    let chosen_id = s.chosen_exchange();
    let room = width.max(240.0);
    let ink = grid::Ink::of(t);
    let cols = request_cols(cx);
    let strip = grid::Table::new(&ink, &cols)
        .fit(room)
        .strip(t, "sitemap-requests-strip");

    let req_list = list(
        "sitemap-inspector-grid",
        total,
        {
            let requests = Rc::clone(&requests);
            move |i| format!("sitemap-req-{}", requests[i].id)
        },
        move |_app: &App, cx: &Cx, i| {
            let t = cx.theme();
            let ink = grid::Ink::of(t);
            let cols = request_cols(cx);
            let table = grid::Table::new(&ink, &cols).fit(room);
            let r = &requests[i];
            let id = r.id;
            let status = if r.status_code > 0 {
                r.status_code.to_string()
            } else {
                "—".to_string()
            };
            let status_ink = theme::status_color(t, (r.status_code > 0).then_some(r.status_code));
            table
                .row(
                    chosen_id == Some(id),
                    [
                        Some(
                            grid::data(&ink, id.to_string(), ink.muted).text_align(TextAlign::End),
                        ),
                        Some(grid::data(
                            &ink,
                            r.method.clone(),
                            theme::method_color(t, &r.method),
                        )),
                        Some(grid::mono(&ink, r.path.clone(), ink.body)),
                        Some(grid::data(&ink, status, status_ink).text_align(TextAlign::End)),
                        Some(grid::data(&ink, tool_label(cx, r.tool), ink.muted)),
                        (r.findings > 0).then(|| {
                            grid::data(&ink, r.findings.to_string(), t.colors.danger)
                                .text_align(TextAlign::End)
                        }),
                        None,
                    ],
                )
                .key(format!("sitemap-req-{id}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| select_exchange(app, id))
                .on_double_click(move |app: &mut App| open_in_repeater(app, id))
                .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                    select_exchange(app, id);
                    app.sitemap.menu_target = Some(MenuTarget::Request(id));
                    app.sitemap.menu.open_at(ev.at);
                })
        },
    );

    ui::part("sitemap-requests")
        .bar(strip)
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "sitemap-inspector-scroll", ui::Surface::Island)
            .child(req_list.w_full())
            .child(
                col().w_full().pad_xy(Tokens::of(t).inset, space::SM).child(
                    ui::text::caption(
                        t,
                        cx.plural("sitemap.requests.count", total as f64, &[("count", &total)]),
                    )
                    .w_full(),
                ),
            )])
        .build(t)
}

// ---- Request and response ----------------------------------------------------------------

/// The shared pair of the chosen request: both halves with Pretty, Headers, Raw and Hex, Wrap,
/// Copy and Hide.
fn exchange_pair(app: &App, cx: &Cx, width: f32) -> El<App> {
    let s = &app.sitemap;
    let read = match &s.exchange {
        Some(Exchange::Read(d)) => Some(d),
        _ => None,
    };
    let failed = match &s.exchange {
        Some(Exchange::Failed(id, e)) => {
            Some(cx.format("sitemap.request_failed", &[("id", &id), ("error", &e)]))
        }
        _ => None,
    };
    let id = s.chosen_exchange();
    let half = |which: Which| {
        let (words, model, get): (
            &str,
            &ContextMenuModel,
            fn(&mut App) -> &mut ContextMenuModel,
        ) = match which {
            Which::Request => (cx.text("sitemap.reading_request"), &s.request_menu, |s| {
                &mut s.sitemap.request_menu
            }),
            Which::Response => (cx.text("sitemap.reading_response"), &s.response_menu, |s| {
                &mut s.sitemap.response_menu
            }),
        };
        let words = match (&failed, read, which) {
            (Some(f), _, _) => f.as_str(),
            (None, Some(_), Which::Request) => cx.text("sitemap.no_request"),
            (None, Some(_), Which::Response) => cx.text("sitemap.no_response"),
            _ => words,
        };
        let half = match read {
            Some(d) => Half::read(&d.view, which, s.exchange_rev, words).status(
                history::detail::status_of(
                    cx,
                    &d.detail.record,
                    d.detail.request_body.len(),
                    &history::detail::Timing::default(),
                    which,
                ),
            ),
            None => Half::empty(words),
        };
        match id.filter(|_| model.is_open() && read.is_some()) {
            Some(id) => half.menu(model, get, request_menu(app, cx, id)),
            None if read.is_some() => half.menu(model, get, Vec::new()),
            None => half,
        }
    };
    Pair::new("sitemap", &s.pair, |s| &mut s.sitemap.pair)
        .width(width)
        .hide(hide_exchange)
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(app, cx)
}

// ---- Message menu ------------------------------------------------------------------------

/// The message of row `id`, read in full when it is the one shown.
fn row_message(s: &State, id: i64) -> Option<Message> {
    if let Some(Exchange::Read(d)) = s.exchange.as_ref().filter(|x| x.id() == id) {
        return Some(Message::from_detail(&d.detail, SOURCE));
    }
    let r = s.rows_by_id.get(&id).and_then(|&i| s.rows.get(i))?;
    Some(Message {
        method: r.method.clone(),
        url: node_url(r.scheme, &r.host, &r.path),
        host: r.host.clone(),
        record: Some(r.id),
        source: SOURCE.to_string(),
        ..Message::default()
    })
}

/// The one scope entry a node offers, by whether it is in scope now (through any rule or
/// allowed host): its label, the rule kind it writes, and whether the rule names the path
/// (a folder) or the whole origin.
fn node_scope_action<'a>(words: &'a Strings, node: &SiteMapNode) -> (&'a str, ScopeRuleKind, bool) {
    let with_path = node.path != "/";
    let label = match (with_path, node.in_scope) {
        (false, false) => "sitemap.menu.add_host",
        (false, true) => "sitemap.menu.remove_host",
        (true, false) => "sitemap.menu.add_path",
        (true, true) => "sitemap.menu.remove_path",
    };
    let kind = if node.in_scope {
        ScopeRuleKind::Exclude
    } else {
        ScopeRuleKind::Include
    };
    (words.get(label), kind, with_path)
}

fn node_scope_item(words: &Strings, node: &SiteMapNode) -> MenuOption<App> {
    let (label, kind, with_path) = node_scope_action(words, node);
    let (scheme, hp, path) = (node.scheme, node.host_port.clone(), node.path.clone());
    MenuOption::new(label).on_press(move |app: &mut App, _| {
        change_node_scope(app, scheme, &hp, &path, kind, with_path);
    })
}

fn message_menu(app: &App, cx: &Cx) -> Vec<MenuOption<App>> {
    let s = &app.sitemap;
    if !s.menu.is_open() {
        return Vec::new();
    }
    match s.menu_target.as_ref() {
        Some(MenuTarget::Node(key)) => {
            let Some(node) = find_node(&s.tree, key) else {
                return Vec::new();
            };
            // The node's newest request stands for it; its URL is the node's.
            let Some(mut msg) = subtree_ids(node).first().and_then(|&id| row_message(s, id)) else {
                return Vec::new();
            };
            msg.url = node_url(node.scheme, &node.host_port, &node.path);
            // No host: the shared host entry edits only the allowed hosts by name, which
            // misreads an origin a rule includes. The node's own entry below goes by its
            // scope state and writes a scope rule.
            msg.host.clear();
            let (hp, path) = (node.host_port.clone(), node.path.clone());
            let (copy_key, expand_key) = (node.key.clone(), node.key.clone());
            let mut extra = vec![node_scope_item(cx.strings(), node)];
            extra.push(
                MenuOption::new(cx.text("sitemap.menu.filter_history")).on_press(
                    move |app: &mut App, act| {
                        filter_in_history(app, act, hp.clone(), path.clone());
                    },
                ),
            );
            extra.push(
                MenuOption::new(if node.request_count == 1 {
                    cx.text("sitemap.menu.copy_url")
                } else {
                    cx.text("sitemap.menu.copy_urls")
                })
                .icon(Builtin::Copy)
                .on_press(move |app: &mut App, act| copy_urls(app, act, &copy_key)),
            );
            if !node.children.is_empty() {
                extra.push(
                    MenuOption::new(cx.text("sitemap.menu.expand"))
                        .on_press(move |app: &mut App, _| expand_branch(app, &expand_key)),
                );
            }
            if host_issue_count(s, &node.host_port) > 0 {
                let hp = node.host_port.clone();
                extra.push(
                    MenuOption::new(cx.text("sitemap.menu.show_issues"))
                        .on_press(move |app: &mut App, act| show_issues(app, act, &hp)),
                );
            }
            let key = node.key.clone();
            let kind = MenuKind::default().extra(extra).delete(
                if node.path == "/" {
                    cx.text("sitemap.menu.delete_host")
                } else {
                    cx.text("sitemap.menu.delete_folder")
                },
                move |app: &mut App, _| set_panel(app, Panel::Delete(key.clone()), true),
            );
            message::menu(app, cx, &msg, kind)
        }
        Some(MenuTarget::Request(id)) => request_menu(app, cx, *id),
        None => Vec::new(),
    }
}

fn request_menu(app: &App, cx: &Cx, id: i64) -> Vec<MenuOption<App>> {
    let Some(msg) = row_message(&app.sitemap, id) else {
        return Vec::new();
    };
    message::menu(app, cx, &msg, MenuKind::default().highlight(vec![id], ""))
}

// ---- Root view ---------------------------------------------------------------------------

/// The island header's tools: search and Filter over the map, open the chosen request in
/// Repeater, read the map again, and More (scope, recording, History).
pub fn header_actions(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let s = &app.sitemap;
    let chosen = s.chosen_exchange();
    let mut bar = ui::header_tools(TOOLBAR);
    if !s.rows.is_empty() || !s.filter.text.is_empty() || s.filter.active() > 0 {
        let filter = (s.panel == Some(Panel::Filter)).then(|| filter_panel(app, cx));
        let labels = ["sitemap.requests", "sitemap.js.title"].map(|key| cx.text(key));
        let tk = Tokens::of(cx.theme());
        let labels_w = labels
            .iter()
            .map(|l| ui::text_w(tk.text.label.size, l) + 2.0 * space::MD + space::XXS)
            .sum::<f32>()
            + 2.0 * space::XXS;
        let switch = ui::segmented("sitemap-view", cx.text("sitemap.show"), labels)
            .chrome()
            .selected(Some(usize::from(s.on_javascript())))
            .on_select(|app: &mut App, _, i| {
                let section = if i == 0 {
                    Section::Requests
                } else {
                    Section::Javascript
                };
                show_section(app, section);
            })
            .build(cx);
        bar = bar
            .control(switch, labels_w)
            .search(
                "sitemap-search",
                cx.text("sitemap.search"),
                &s.filter.text,
                |app: &mut App, v| edit_filter(app, |f| f.text = v),
            )
            .filter(
                "sitemap-filter",
                s.filter.active() + usize::from(s.hide_empty),
                |s: &mut App, on| set_panel(s, Panel::Filter, on),
                filter,
            )
            .tool(
                "sitemap-insp-repeater",
                cx.text("sitemap.open_repeater"),
                Builtin::Send,
                if s.on_javascript() {
                    !js::can_send(app)
                } else {
                    chosen.is_none()
                },
                move |app: &mut App, act| {
                    if app.sitemap.on_javascript() {
                        js::send_to_repeater(app, act);
                    } else if let Some(id) = app.sitemap.chosen_exchange() {
                        open_in_repeater(app, id);
                    }
                },
            );
    }
    let rules = scope::saved_rule_count(app);
    let rules_label = if rules == 0 {
        cx.text("sitemap.edit_scope").to_string()
    } else {
        cx.plural(
            "sitemap.edit_scope.rules",
            rules as f64,
            &[("count", &rules)],
        )
    };
    let record = scope::records(app);
    bar = bar
        .tool(
            "sitemap-refresh",
            cx.text("sitemap.reload"),
            Builtin::Refresh,
            s.loading,
            |app: &mut App, _| app.refreshing(reload),
        )
        .more(
            MenuOption::new(rules_label)
                .icon(Builtin::Sliders)
                .on_press(|s: &mut App, act| s.open_pane(act, Pane::Scope)),
        )
        .more(
            MenuOption::new(cx.text(scope::RECORD_LABEL))
                .checked(record == Some(true))
                .disabled(record.is_none())
                .on_press(move |app: &mut App, _| {
                    if let Some(on) = record {
                        scope::set_record(app, !on);
                    }
                }),
        );
    if let Some(node) = s.selected_node() {
        let (hp, path) = (node.host_port.clone(), node.path.clone());
        bar = bar.more(
            MenuOption::new(cx.text("sitemap.menu.filter_history")).on_press(
                move |app: &mut App, act| {
                    filter_in_history(app, act, hp.clone(), path.clone());
                },
            ),
        );
    }
    bar
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let s = &app.sitemap;
    let width = app.pane_width(cx, Pane::SiteMap);
    // The tree beside the requests; the pair joins under the requests once one is chosen. Over
    // them when the pane leaves the requests too little room beside the tree.
    let compact = width - TREE_W < REQUESTS_LEAST_W;
    let split = ui::split(
        "sitemap-split",
        cx.text("sitemap.resize_tree"),
        &s.tree_split,
        app.body_box(cx, Pane::SiteMap),
    );
    let split = if compact {
        split
            .axis(ui::Axis::Vertical)
            .initial_px(TREE_H)
            .min(120.0, 200.0)
            .max_first(400.0)
    } else {
        split.initial_px(TREE_W).min(200.0, 360.0).max_first(560.0)
    }
    .bounds(0.05, 0.95);
    let right_w = split.layout().second.0;
    let top = |width: f32| {
        if s.on_javascript() {
            js::part(app, cx, width)
        } else {
            requests_part(app, cx, width)
        }
    };
    let right = if s.chosen_exchange().is_some() {
        ui::split(
            "sitemap-right-split",
            cx.text("sitemap.resize_requests"),
            &s.requests_ratio,
            split.layout().second,
        )
        .axis(ui::Axis::Vertical)
        .bounds(0.2, 0.8)
        .build(cx, top(right_w), exchange_pair(app, cx, right_w), |app| {
            &mut app.sitemap.requests_ratio
        })
    } else {
        top(right_w).w_full().h_full()
    };
    let split = split.build(cx, tree_region(app, cx), right, |app| {
        &mut app.sitemap.tree_split
    });
    let regions = ContextMenu::new("sitemap-context-menu", split.w_full().h_full())
        .items(message_menu(app, cx))
        .bind(&app.sitemap.menu, |s: &mut App| &mut s.sitemap.menu)
        .build(cx)
        .w_full()
        .grow(1.0)
        .h(0.0);

    let mut pane = col().key("sitemap-pane").w_full().h_full().child(regions);
    if let Some(Panel::Delete(key)) = &s.panel {
        pane = pane.children(delete_dialog(app, cx, key));
    }
    pane
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use domain::TrafficRecord;

    #[test]
    fn a_folder_of_a_hundred_thousand_paths_builds_at_once() {
        let rows: Vec<SiteMapRow> = (0..100_000)
            .map(|id| SiteMapRow {
                id,
                timestamp_ms: id,
                method: "GET".to_string(),
                scheme: "https",
                host: "target.test:443".to_string(),
                path: format!("/api/items/{id}"),
                status_code: 200,
                tool: TrafficTool::Proxy,
                in_scope: true,
                findings: 0,
                mime: Mime::Json,
            })
            .collect();
        let started = std::time::Instant::now();
        let tree = build_site_map(&rows, &MapFilter::default());
        let took = started.elapsed();
        eprintln!("site map tree of 100k: {took:?}");
        assert_eq!(tree[0].children[0].children[0].children.len(), 100_000);
        assert!(took.as_secs() < 20, "{took:?}");
    }

    fn mixed(n: i64) -> Vec<SiteMapRow> {
        let urls = [
            ("http", "a.test:80", "/x/y?q=1"),
            ("https", "a.test:80", "/x"),
            ("https", "b.test:443", "/"),
            ("https", "b.test:443", "/Z/y/w"),
            ("http", "a.test:80", "/x/y"),
            ("https", "b.test:443", "/z/y"),
        ];
        (1..=n)
            .map(|id| {
                let (scheme, host, path) = urls[(id as usize * 7) % urls.len()];
                row(id, id * 10, (scheme, host, path), 200, id % 3 != 0, 0)
            })
            .collect()
    }

    #[test]
    fn new_exchanges_and_answers_change_the_tree_as_a_rebuild_would() {
        for in_scope_only in [false, true] {
            let mut s = State::default();
            s.filter.in_scope_only = in_scope_only;
            s.apply_rows(mixed(4));
            // The tree is brought up to date, not built again.
            let builds = s.builds;
            // Rows come in newest first, as the store gives them; ones held change.
            let mut next = mixed(11);
            next.reverse();
            for r in next.iter_mut().filter(|r| r.id == 2 || r.id == 4) {
                r.status_code = 404;
                r.findings = 2;
            }
            s.apply_rows(next);
            assert_eq!(s.rows.len(), 11);
            assert_eq!(s.builds, builds, "{in_scope_only}: built again");
            assert_eq!(
                s.tree,
                build_site_map(&s.rows, &s.filter),
                "{in_scope_only}"
            );
            // A row that left the answer builds the tree again.
            s.apply_rows(mixed(11).into_iter().skip(3).collect());
            assert_eq!(s.tree, build_site_map(&s.rows, &s.filter));
        }
    }

    fn row(
        id: i64,
        ts: i64,
        url: (&'static str, &str, &str),
        status_code: u16,
        in_scope: bool,
        findings: u32,
    ) -> SiteMapRow {
        let (scheme, host, path) = url;
        SiteMapRow {
            id,
            timestamp_ms: ts,
            method: "GET".to_string(),
            scheme,
            host: host.to_string(),
            path: path.to_string(),
            status_code,
            tool: TrafficTool::Proxy,
            in_scope,
            findings,
            mime: Mime::Html,
        }
    }

    #[test]
    fn a_path_nested_deep_keeps_its_row_indent_within_the_cap() {
        let deep = format!("/{}", ["d"; 40].join("/"));
        let mut s = State::default();
        s.apply_rows(vec![row(
            1,
            1,
            ("http", "127.0.0.1:54321", &deep),
            200,
            true,
            0,
        )]);
        s.filter.text = "d".to_string();
        s.rebuild_visible();
        assert_eq!(s.visible.len(), 41, "the host and every folder show");
        let last = s.visible.last().unwrap();
        assert_eq!(last.depth, 40);
        let cap = indent_of(0.0, INDENT_LEVELS);
        let widest = s
            .visible
            .iter()
            .map(|v| indent_of(0.0, v.depth))
            .fold(0.0, f32::max);
        assert_eq!(widest, cap, "no row indents past {INDENT_LEVELS} levels");
        assert!(
            indent_of(0.0, 3) < indent_of(0.0, 4),
            "shallow levels still step in"
        );
    }

    #[test]
    fn an_exchange_shown_from_another_pane_is_chosen_in_its_folder() {
        let mut s = State::default();
        let url = |path| ("https", "b.test:443", path);
        s.apply_rows(vec![
            row(1, 1, url("/app/admin/keys?x=1"), 200, true, 0),
            row(2, 2, url("/app"), 200, true, 0),
        ]);
        // A filter that hides it does not keep it from being shown.
        s.filter.text = "nothing like it".to_string();
        s.rebuild_tree();
        assert!(s.choose_exchange(1));
        assert_eq!(s.chosen_exchange(), Some(1));
        let chosen = s.selected_key.clone().unwrap();
        assert!(s.visible.iter().any(|v| v.key == chosen));
        assert!(!s.choose_exchange(9));
        assert_eq!(s.chosen_exchange(), Some(1), "one it does not hold");
    }

    #[test]
    fn a_branch_shows_no_message_until_one_of_its_requests_is_chosen() {
        let mut s = State::default();
        s.apply_rows(mixed(6));
        let node = s
            .visible
            .iter()
            .find(|v| v.host_port == "b.test:443" && v.path == "/")
            .map(|v| v.key.clone())
            .unwrap();
        s.selected_key = Some(node);
        let held = subtree_ids(s.selected_node().unwrap());
        let inside = held[0];
        let outside = s
            .rows
            .iter()
            .map(|r| r.id)
            .find(|id| !held.contains(id))
            .unwrap();

        assert_eq!(
            s.chosen_exchange(),
            None,
            "choosing a branch picks no request"
        );
        s.selected_exchange = Some(inside);
        assert_eq!(s.chosen_exchange(), Some(inside));
        // A request of another branch is not this branch's choice.
        s.selected_exchange = Some(outside);
        assert_eq!(s.chosen_exchange(), None);
    }

    #[test]
    fn builds_hierarchy_counts_latest_status_and_strips_queries() {
        let rows = vec![
            row(
                1,
                100,
                ("https", "shop.example:443", "/api/users?page=1"),
                200,
                true,
                0,
            ),
            row(
                2,
                200,
                ("https", "shop.example:443", "/api/users?page=2"),
                403,
                true,
                2,
            ),
            row(
                3,
                150,
                ("https", "shop.example:443", "/api/orders"),
                500,
                true,
                1,
            ),
            row(
                4,
                300,
                ("http", "cdn.example:8080", "/logo.png"),
                200,
                false,
                0,
            ),
        ];

        let tree = build_site_map(&rows, &MapFilter::default());
        assert_eq!(tree.len(), 2);
        // Sorted alphabetically by label: http://cdn.example:8080 then https://shop.example
        assert_eq!(tree[0].label, "http://cdn.example:8080");
        assert!(!tree[0].in_scope);
        assert_eq!(tree[1].label, "https://shop.example");
        assert!(tree[1].in_scope);
        assert_eq!(tree[1].request_count, 3);
        assert_eq!(tree[1].findings, 3);
        assert_eq!(tree[1].latest_status, 403);

        let api = &tree[1].children[0];
        assert_eq!(api.path, "/api");
        assert_eq!(api.children.len(), 2);
        let users = api.children.iter().find(|c| c.label == "users").unwrap();
        assert_eq!(users.own_ids, vec![2, 1]);
        assert_eq!(subtree_ids(&tree[1]), vec![3, 2, 1]);
    }

    #[test]
    fn filters_by_text_and_hide_out_of_scope() {
        let rows = vec![
            row(1, 100, ("https", "shop.example", "/admin"), 403, true, 0),
            row(2, 200, ("https", "ads.example", "/track"), 200, false, 0),
        ];

        let in_scope_only = build_site_map(
            &rows,
            &MapFilter {
                in_scope_only: true,
                ..MapFilter::default()
            },
        );
        assert_eq!(in_scope_only.len(), 1);
        assert_eq!(in_scope_only[0].host_port, "shop.example");

        let by_status = build_site_map(
            &rows,
            &MapFilter {
                text: "403".to_string(),
                ..MapFilter::default()
            },
        );
        assert_eq!(by_status.len(), 1);
        assert_eq!(by_status[0].request_count, 1);
    }

    #[test]
    fn status_and_mime_filters_drop_rows_before_counting() {
        let mut script = row(3, 300, ("https", "shop.example", "/app.js"), 200, true, 0);
        script.mime = Mime::Script;
        let rows = vec![
            row(1, 100, ("https", "shop.example", "/admin"), 403, true, 0),
            row(2, 200, ("https", "shop.example", "/"), 0, true, 0),
            script,
        ];
        let tree = build_site_map(
            &rows,
            &MapFilter {
                hidden_status: vec![StatusClass::ClientError, StatusClass::NoResponse],
                ..MapFilter::default()
            },
        );
        assert_eq!(tree[0].request_count, 1);
        assert_eq!(subtree_ids(&tree[0]), vec![3]);

        let tree = build_site_map(
            &rows,
            &MapFilter {
                hidden_mime: vec![Mime::Script],
                ..MapFilter::default()
            },
        );
        assert_eq!(subtree_ids(&tree[0]), vec![2, 1]);
        assert_eq!(
            Mime::of("application/javascript; charset=utf-8"),
            Mime::Script
        );
        assert_eq!(Mime::of("text/html"), Mime::Html);
        assert_eq!(StatusClass::of(302), StatusClass::Redirect);
    }

    #[test]
    fn a_node_offers_one_scope_entry_by_its_scope_state() {
        let words = crate::i18n::catalogs().unwrap().strings_for(&["en"]);
        let rows = vec![
            // In scope through a rule, not an allowed host: the entry still removes it.
            row(1, 100, ("https", "shop.example", "/api/cart"), 200, true, 0),
            row(2, 200, ("https", "ads.example", "/track"), 200, false, 0),
        ];
        let tree = build_site_map(&rows, &MapFilter::default());
        let ads = tree.iter().find(|n| n.host_port == "ads.example").unwrap();
        let shop = tree.iter().find(|n| n.host_port == "shop.example").unwrap();
        assert_eq!(
            node_scope_action(&words, shop),
            ("Remove host from scope", ScopeRuleKind::Exclude, false)
        );
        assert_eq!(
            node_scope_action(&words, ads),
            ("Add host to scope", ScopeRuleKind::Include, false)
        );
        assert_eq!(
            node_scope_action(&words, &shop.children[0]),
            ("Remove path from scope", ScopeRuleKind::Exclude, true)
        );
        // Removing the origin writes an exclude rule for the whole host, not a path.
        let rule = scope_rule_for_node("https", "shop.example", "/", ScopeRuleKind::Exclude, false);
        let next = apply_node_rule(&[], rule);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].kind, ScopeRuleKind::Exclude);
        assert_eq!(next[0].host, "shop.example");
    }

    #[test]
    fn hiding_empty_folders_folds_single_child_chains() {
        let rows = vec![
            row(
                1,
                100,
                ("https", "shop.example", "/api/v1/users"),
                200,
                true,
                0,
            ),
            row(
                2,
                200,
                ("https", "shop.example", "/api/v1/orders"),
                200,
                true,
                0,
            ),
        ];
        let tree = build_site_map(&rows, &MapFilter::default());
        let shown = flatten_visible(&tree, &HashSet::new(), true, true);
        let labels: Vec<&str> = shown.iter().map(|v| v.label.as_str()).collect();
        assert_eq!(
            labels,
            vec!["https://shop.example", "api/v1", "orders", "users"]
        );
        // The folded row stands for the deepest folder: choosing it lists that folder.
        assert_eq!(shown[1].key, "https://shop.example/api/v1");

        let shown = flatten_visible(&tree, &HashSet::new(), true, false);
        assert_eq!(shown.len(), 5);
    }

    #[test]
    fn scope_rule_toggling_replaces_opposite_without_duplicates() {
        let include = scope_rule_for_node(
            "https",
            "shop.example:8443",
            "/api/v1",
            ScopeRuleKind::Include,
            true,
        );
        assert_eq!(include.protocol, ScopeProtocol::Https);
        assert_eq!(include.host, "shop.example");
        assert_eq!(include.port, Some(8443));
        assert_eq!(include.path, "/api/v1(?:/|$)");

        let rules = apply_node_rule(&[], include.clone());
        assert_eq!(rules.len(), 1);
        // Adding same rule again does not duplicate
        let rules = apply_node_rule(&rules, include);
        assert_eq!(rules.len(), 1);

        // Switching to exclude replaces include for the same target
        let exclude = scope_rule_for_node(
            "https",
            "shop.example:8443",
            "/api/v1",
            ScopeRuleKind::Exclude,
            true,
        );
        let rules = apply_node_rule(&rules, exclude);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].kind, ScopeRuleKind::Exclude);
    }

    #[test]
    fn history_query_quotes_host_and_path() {
        assert_eq!(
            history_query_for_node("shop.example:443", "/"),
            "req.host = \"shop.example:443\""
        );
        assert_eq!(
            history_query_for_node("shop.example:443", "/api/users"),
            "req.host = \"shop.example:443\" AND req.path = \"/api/users\""
        );
    }

    #[tokio::test]
    async fn delete_host_takes_its_requests_and_the_bodies_only_they_used() {
        use domain::TrafficState;
        let dir =
            std::env::temp_dir().join(format!("penta-weft-sitemap-delete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = tokio::task::spawn_blocking({
            let dir = dir.clone();
            move || Host::open(&dir).map(Arc::new)
        })
        .await
        .unwrap()
        .unwrap();
        let put = |b: &str| host.blobs.put(b.as_bytes(), &domain::blobs::pin()).unwrap();
        let (own, shared, other) = (put("shop only"), put("shared body"), put("other only"));
        let record = |h: &str, path: &str, req: &str, resp: &str| TrafficRecord {
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: h.to_string(),
            path: path.to_string(),
            status_code: 200,
            request_blob_hash: Some(req.to_string()),
            response_blob_hash: Some(resp.to_string()),
            scheme: TrafficScheme::Http,
            tool: TrafficTool::Proxy,
            state: TrafficState::Complete,
            ..TrafficRecord::default()
        };
        let mut older = 0;
        // Same host:port over TLS: another origin, which stays. A row recorded without a
        // scheme is filed under http here, so it goes.
        let tls = TrafficRecord {
            scheme: TrafficScheme::Https,
            ..record("shop.test:80", "/tls", &other, &other)
        };
        let unknown = TrafficRecord {
            scheme: TrafficScheme::Unknown,
            ..record("shop.test:80", "/legacy", &own, &own)
        };
        for r in [
            record("shop.test:80", "/old", &own, &own),
            record("shop.test:80", "/a", &own, &shared),
            record("shop.test:80", "/b/c", &own, &own),
            record("myshop.test:80", "/", &other, &shared),
            tls,
            unknown,
        ] {
            let id = host.store.record_traffic(&r).unwrap();
            if older == 0 {
                older = id;
            }
        }

        // The oldest row of the host lies beyond the rows the site map loaded.
        let mut rows = host.sitemap_load().await.unwrap().rows;
        rows.retain(|row| row.id != older);
        let tree = build_site_map(&rows, &MapFilter::default());
        let filtered = MapFilter {
            text: "/a".to_string(),
            ..MapFilter::default()
        };
        let (shown, _) = delete_plan(&tree, &filtered, "http://shop.test:80/").unwrap();
        assert!(
            matches!(&shown, DeletePlan::Requests(ids) if ids.len() == 3),
            "a filtered host deletes what the tree shows: {shown:?}"
        );
        let (folder, _) =
            delete_plan(&tree, &MapFilter::default(), "http://shop.test:80/b").unwrap();
        assert!(matches!(folder, DeletePlan::Requests(ids) if ids.len() == 1));
        let (plan, label) =
            delete_plan(&tree, &MapFilter::default(), "http://shop.test:80/").unwrap();
        assert_eq!(
            (&plan, label.as_str()),
            (
                &DeletePlan::Origin {
                    host_port: "shop.test:80".to_string(),
                    schemes: vec!["http", ""],
                },
                "http://shop.test"
            )
        );
        // Bodies written before the grace window, so the deletion may take them.
        let written = std::time::SystemTime::now() - 2 * domain::blobs::BLOB_REMOVAL_GRACE;
        // A new folder's workspace data lives in `<folder>/.penta/workspace`.
        let blobs_dir =
            domain::WorkspaceLayout::from_root(dir.join(".penta").join("workspace")).blobs_dir;
        for hash in [&own, &shared, &other] {
            std::fs::File::open(blobs_dir.join(&hash[..2]).join(hash))
                .and_then(|f| f.set_modified(written))
                .unwrap();
        }
        let gone = run_delete(Arc::clone(&host), plan).await.unwrap();
        assert_eq!(gone.deleted, 4, "{gone:?}");
        assert_eq!(gone.orphaned, vec![own.clone()], "{gone:?}");

        let mut left: Vec<String> = host
            .sitemap_load()
            .await
            .unwrap()
            .rows
            .iter()
            .map(|r| format!("{}{}", r.host, r.path))
            .collect();
        left.sort();
        assert_eq!(left, ["myshop.test:80/", "shop.test:80/tls"]);
        assert!(
            host.blobs.get(&own).is_err(),
            "a body only the host used goes"
        );
        assert!(
            host.blobs.get(&shared).is_ok(),
            "a body another request uses stays"
        );
        assert!(host.blobs.get(&other).is_ok());
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_urls_lists_each_url_once_and_expand_reaches_every_folder() {
        let rows = vec![
            row(
                1,
                100,
                ("https", "shop.example:443", "/api/v1/users?page=1"),
                200,
                true,
                0,
            ),
            row(
                2,
                200,
                ("https", "shop.example:443", "/api/v1/users?page=1"),
                200,
                true,
                0,
            ),
            row(
                3,
                300,
                ("https", "shop.example:443", "/api/orders"),
                200,
                true,
                0,
            ),
            row(
                4,
                400,
                ("http", "cdn.example:8080", "/logo.png"),
                200,
                false,
                0,
            ),
        ];
        let by_id: HashMap<i64, usize> = rows.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
        let tree = build_site_map(&rows, &MapFilter::default());
        let shop = tree
            .iter()
            .find(|n| n.host_port == "shop.example:443")
            .unwrap();
        assert_eq!(
            urls_of(&rows, &by_id, &subtree_ids(shop)),
            vec![
                "https://shop.example/api/orders",
                "https://shop.example/api/v1/users?page=1"
            ]
        );
        let mut keys = Vec::new();
        branch_keys(shop, &mut keys);
        assert_eq!(
            keys,
            vec![
                "https://shop.example:443/",
                "https://shop.example:443/api",
                "https://shop.example:443/api/v1"
            ]
        );
        let shown = flatten_visible(&tree, &keys.into_iter().collect(), false, false);
        assert!(shown.iter().any(|v| v.label == "users"));
        assert!(
            !shown.iter().any(|v| v.label == "logo.png"),
            "cdn stays folded"
        );
    }
}

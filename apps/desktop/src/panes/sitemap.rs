//! Site Map pane: origin → path target tree built from recorded traffic, with scope include/exclude
//! rules, out-of-scope recording toggle, and an exchange inspector that opens requests in Repeater
//! or filters them in HTTP History.
//!
//! Collapsible site hierarchy, live scope rules, and quick jumps into History and Repeater.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use penta_core::{
    Actor, EventKind, HeaderList, TrafficRecord, TrafficScheme, TrafficTool, WorkspaceEvent,
    WorkspaceStore,
};
use penta_policy::{ScopePolicy, ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec};
use serde::{Deserialize, Serialize};
use weft::kit::{Checkbox, ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{
    Act, Align, Builtin, ContextEvent, Cursor, Cx, El, Role, TextAlign, Theme, col, el, icon, list,
    row,
};

use crate::App;
use crate::host::{Detail, Host};
use crate::panes::message::{self, MenuKind, Message};
use crate::panes::{Pane, history, repeater};
use crate::theme;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid, space};

/// Newest exchanges the site map reads; matches `target_cmds.rs`.
const SITE_MAP_ROW_LIMIT: usize = 10_000;
const DESKTOP_SCOPE_KV: &str = "desktop_scope";
const DESKTOP_CAPTURE_KV: &str = "desktop_capture";

const SEARCH_LONG: &str = "Filter by URL, method or status";
const SEARCH_SHORT: &str = "Filter site map";
const TOOLBAR: &str = "sitemap-toolbar";
const SOURCE: &str = "Site map";
const FILTER_PANEL_W: f32 = 300.0;
/// Room the one-line rule rows need; narrower panes stack each rule on two lines.
const RULES_PANEL_W: f32 = 880.0;
/// The tree's request count column.
const COUNT_W: f32 = 40.0;
/// The tree's starting width beside the requests, and height above them when narrow.
const TREE_W: f32 = 320.0;
const TREE_H: f32 = 200.0;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredScope {
    allow: Vec<String>,
    deny: Vec<String>,
    allow_loopback_lab: bool,
    #[serde(default)]
    rules: Vec<ScopeRule>,
}

#[derive(Default, Serialize, Deserialize)]
struct CapturePrefs {
    record_out_of_scope: Option<bool>,
}

fn save_desktop_scope(store: &WorkspaceStore, scope: &ScopePolicy) -> Result<(), String> {
    let saved = StoredScope {
        allow: scope.allow_hosts().to_vec(),
        deny: scope.deny_hosts().to_vec(),
        allow_loopback_lab: scope.allow_loopback_lab(),
        rules: scope.rules().to_vec(),
    };
    let raw = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
    store
        .set_kv(DESKTOP_SCOPE_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

fn records_out_of_scope(store: &WorkspaceStore) -> bool {
    store
        .get_kv(DESKTOP_CAPTURE_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<CapturePrefs>(&raw).ok())
        .and_then(|prefs| prefs.record_out_of_scope)
        == Some(true)
}

fn proxy_scope(store: &WorkspaceStore, scope: &ScopePolicy) -> ScopePolicy {
    if records_out_of_scope(store) {
        ScopePolicy::new(
            Vec::new(),
            scope.deny_hosts().to_vec(),
            scope.allow_loopback_lab(),
        )
        .with_passive_only_lock(scope.passive_only_lock())
        .for_operator()
    } else {
        scope.for_operator()
    }
}

fn record_scheme(record: &TrafficRecord) -> &'static str {
    match record.scheme {
        TrafficScheme::Https => "https",
        TrafficScheme::Http => "http",
        TrafficScheme::Unknown if record.host.ends_with(":443") => "https",
        TrafficScheme::Unknown => "http",
    }
}

fn record_url(record: &TrafficRecord) -> String {
    format!("{}://{}{}", record_scheme(record), record.host, record.path)
}

fn tool_label(tool: TrafficTool) -> &'static str {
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
        TrafficTool::Unknown => "Unknown",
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

    fn label(self) -> &'static str {
        match self {
            Mime::Html => "HTML",
            Mime::Script => "Script",
            Mime::Json => "JSON",
            Mime::Css => "CSS",
            Mime::Image => "Images",
            Mime::Other => "Other",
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

    fn label(self) -> &'static str {
        match self {
            StatusClass::Success => "2xx success",
            StatusClass::Redirect => "3xx redirection",
            StatusClass::ClientError => "4xx client error",
            StatusClass::ServerError => "5xx server error",
            StatusClass::NoResponse => "No response",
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

/// What `Host::sitemap_load` returns.
#[derive(Debug, Clone)]
pub struct SiteMapSnapshot {
    pub rows: Vec<SiteMapRow>,
    pub rules: Vec<ScopeRuleSpec>,
    pub record_out_of_scope: bool,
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

impl Host {
    /// Load recorded site map rows, compiled scope rules, and out-of-scope recording preference.
    pub fn sitemap_load(
        &self,
    ) -> impl Future<Output = Result<SiteMapSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let scope = Arc::clone(&self.scope);
        async move {
            let (operator_scope, rules) = {
                let guard = scope.lock().await;
                let rules = guard.rules().iter().map(|r| r.spec().clone()).collect();
                (guard.for_operator(), rules)
            };
            tokio::task::spawn_blocking(move || {
                let traffic = store
                    .list_traffic(SITE_MAP_ROW_LIMIT)
                    .map_err(|e| e.to_string())?;
                let mut findings: HashMap<i64, u32> = HashMap::new();
                for finding in store.list_findings().map_err(|e| e.to_string())? {
                    if let Some(id) = finding.traffic_id {
                        *findings.entry(id).or_default() += 1;
                    }
                }
                let rows = traffic
                    .into_iter()
                    .map(|record| SiteMapRow {
                        in_scope: operator_scope.url_in_scope(&record_url(&record)),
                        findings: findings.get(&record.id).copied().unwrap_or(0),
                        scheme: record_scheme(&record),
                        id: record.id,
                        timestamp_ms: record.timestamp_ms,
                        method: record.method,
                        host: record.host,
                        path: record.path,
                        status_code: record.status_code,
                        tool: record.tool,
                        mime: HeaderList::from_json(&record.response_headers_json)
                            .ok()
                            .and_then(|h| h.get_joined("content-type"))
                            .map_or(Mime::Other, |ct| Mime::of(&ct)),
                    })
                    .collect();
                let record_out_of_scope = records_out_of_scope(&store);
                Ok(SiteMapSnapshot {
                    rows,
                    rules,
                    record_out_of_scope,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Replace the ordered include/exclude scope rules, apply to the running proxy, persist to
    /// `desktop_scope`, and notify the workspace bus (as `target_cmds::set_scope_rules`).
    pub fn sitemap_set_scope_rules(
        &self,
        rules: Vec<ScopeRuleSpec>,
    ) -> impl Future<Output = Result<Vec<ScopeRuleSpec>, String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let proxy = Arc::clone(&self.proxy);
        async move {
            let compiled = rules
                .into_iter()
                .enumerate()
                .map(|(i, spec)| {
                    ScopeRule::try_from(spec).map_err(|e| format!("Rule {}: {e}", i + 1))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let saved = {
                let mut guard = scope.lock().await;
                let candidate = guard.clone().with_rules(compiled);
                save_desktop_scope(&store, &candidate)?;
                *guard = candidate;
                if let Some(running) = proxy.lock().await.as_ref() {
                    running.update_scope(proxy_scope(&store, &guard));
                }
                guard
                    .rules()
                    .iter()
                    .map(|rule| rule.spec().clone())
                    .collect()
            };
            bus.publish(
                Actor::Operator,
                EventKind::AssetUpdated,
                "Updated workspace scope rules",
            );
            Ok(saved)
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

fn sort_tree(nodes: &mut [SiteMapNode]) {
    nodes.sort_by(|a, b| {
        a.label
            .to_ascii_lowercase()
            .cmp(&b.label.to_ascii_lowercase())
            .then_with(|| a.label.cmp(&b.label))
    });
    for node in nodes {
        node.own_ids.sort_by(|a, b| b.cmp(a));
        sort_tree(&mut node.children);
    }
}

/// Build the origin → path tree from recorded exchanges, filtering before counting.
pub fn build_site_map(rows: &[SiteMapRow], filter: &MapFilter) -> Vec<SiteMapNode> {
    let needle = filter.text.trim().to_ascii_lowercase();
    let mut origins: Vec<SiteMapNode> = Vec::new();
    let mut origin_idx: HashMap<String, usize> = HashMap::new();

    for row in rows {
        if (filter.in_scope_only && !row.in_scope)
            || filter
                .hidden_status
                .contains(&StatusClass::of(row.status_code))
            || filter.hidden_mime.contains(&row.mime)
            || !row_matches(row, &needle)
        {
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
            let pos = if let Some(p) = current.children.iter().position(|c| c.label == seg) {
                p
            } else {
                let p = current.children.len();
                current.children.push(new_node(
                    row.scheme,
                    &row.host,
                    path.clone(),
                    seg.to_string(),
                ));
                p
            };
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleSelect {
    Kind(usize),
    Protocol(usize),
}

/// The popover panel open, at most one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    Filter,
    Rules,
}

/// What the message menu was opened on.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MenuTarget {
    Node(String),
    Request(i64),
    Detail,
}

/// The chosen exchange's request and response, as read.
enum Exchange {
    Loading(i64),
    Failed(i64, String),
    Read(Box<Detail>),
}

impl Exchange {
    fn id(&self) -> i64 {
        match self {
            Exchange::Loading(id) | Exchange::Failed(id, _) => *id,
            Exchange::Read(d) => d.record.id,
        }
    }
}

pub struct State {
    rows: Vec<SiteMapRow>,
    rows_by_id: HashMap<i64, usize>,
    tree: Vec<SiteMapNode>,
    visible: Rc<[VisibleNode]>,
    expanded: HashSet<String>,
    selected_key: Option<String>,
    selected_exchange: Option<i64>,
    filter: MapFilter,
    hide_empty: bool,
    record_out_of_scope: bool,
    rules: Vec<ScopeRuleSpec>,
    rules_draft: Vec<ScopeRuleSpec>,
    /// The port typed in each draft rule, kept as typed so a bad value stays visible and
    /// blocks the save instead of turning into "any port".
    rule_ports: Vec<String>,
    panel: Option<Panel>,
    open_rule_select: Option<RuleSelect>,
    saving_rules: bool,
    loaded: bool,
    loading: bool,
    load_error: Option<String>,
    pending_reload: bool,
    exchange: Option<Exchange>,
    /// The tree's share of the body (beside the rest, over it when the pane is narrow), and
    /// the share of the rest the requests take.
    tree_split: ui::SplitState,
    requests_ratio: ui::SplitState,
    menu: ContextMenuModel,
    menu_target: Option<MenuTarget>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            rows_by_id: HashMap::new(),
            tree: Vec::new(),
            visible: Rc::from([]),
            expanded: HashSet::new(),
            selected_key: None,
            selected_exchange: None,
            filter: MapFilter::default(),
            hide_empty: false,
            record_out_of_scope: false,
            rules: Vec::new(),
            rules_draft: Vec::new(),
            rule_ports: Vec::new(),
            panel: None,
            open_rule_select: None,
            saving_rules: false,
            loaded: false,
            loading: false,
            load_error: None,
            pending_reload: false,
            exchange: None,
            tree_split: ui::SplitState::default(),
            requests_ratio: ui::SplitState::new(0.45),
            menu: ContextMenuModel::new(),
            menu_target: None,
        }
    }
}

impl State {
    fn rebuild_tree(&mut self) {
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

    fn set_rules_draft(&mut self, rules: Vec<ScopeRuleSpec>) {
        self.rule_ports = rules
            .iter()
            .map(|r| r.port.map(|p| p.to_string()).unwrap_or_default())
            .collect();
        self.rules_draft = rules;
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

    /// The exchange the right side shows: the one picked, else the node's newest.
    fn chosen_exchange(&self) -> Option<i64> {
        let node = self.selected_node()?;
        let ids = subtree_ids(node);
        self.selected_exchange
            .filter(|id| ids.contains(id))
            .or_else(|| ids.first().copied())
    }
}

// ---- Lifecycle & actions -----------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.sitemap.loaded && !app.sitemap.loading {
        reload(app);
    }
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if matches!(
        ev.kind,
        EventKind::TrafficExchangeCaptured | EventKind::AssetUpdated
    ) {
        on_lag(app);
    }
}

/// Read the map again once it has been opened, after the load in flight if there is one.
pub fn on_lag(app: &mut App) {
    if !app.sitemap.loaded {
        return;
    }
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
    app.spawn(host.sitemap_load(), |app, _, result| {
        app.sitemap.loading = false;
        app.sitemap.loaded = true;
        match result {
            Ok(snap) => {
                let s = &mut app.sitemap;
                s.load_error = None;
                s.rows_by_id = snap
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.id, i))
                    .collect();
                s.rows = snap.rows;
                s.rules = snap.rules.clone();
                if s.panel != Some(Panel::Rules) {
                    s.set_rules_draft(snap.rules);
                }
                s.record_out_of_scope = snap.record_out_of_scope;
                s.rebuild_tree();
                load_chosen(app);
            }
            Err(e) => app.sitemap.load_error = Some(e),
        }
        if app.sitemap.pending_reload {
            reload(app);
        }
    });
}

fn persist_rules(app: &mut App, next: Vec<ScopeRuleSpec>, notice: String) {
    let Some(host) = app.host.clone() else { return };
    app.sitemap.saving_rules = true;
    app.spawn(host.sitemap_set_scope_rules(next), move |app, _, result| {
        app.sitemap.saving_rules = false;
        match result {
            Ok(saved) => {
                app.sitemap.rules = saved.clone();
                app.sitemap.set_rules_draft(saved);
                app.toast(Tone::Success, notice);
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Scope was not saved: {e}")),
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
    let next = apply_node_rule(&app.sitemap.rules, rule);
    let notice = match kind {
        ScopeRuleKind::Include => format!("{target} added to scope"),
        ScopeRuleKind::Exclude => format!("{target} removed from scope"),
    };
    persist_rules(app, next, notice);
}

fn toggle_record_out_of_scope(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let next = !app.sitemap.record_out_of_scope;
    app.sitemap.record_out_of_scope = next;
    app.spawn(
        host.set_record_out_of_scope(next),
        move |app, _, result| match result {
            Ok(()) => app.toast(
                Tone::Neutral,
                if next {
                    "Recording out-of-scope traffic."
                } else {
                    "Out-of-scope traffic will pass through unrecorded."
                },
            ),
            Err(e) => {
                app.sitemap.record_out_of_scope = !next;
                app.toast(Tone::Danger, format!("Capture setting not saved: {e}"));
            }
        },
    );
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
            Err(e) => app.toast(Tone::Danger, format!("Could not load #{id}: {e}")),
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
}

fn select_exchange(app: &mut App, id: i64) {
    app.sitemap.selected_exchange = Some(id);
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
    app.spawn(host.traffic_detail(id), move |app, _, result| {
        // A later choice wins over this read.
        if app.sitemap.exchange.as_ref().map(Exchange::id) != Some(id) {
            return;
        }
        app.sitemap.exchange = Some(match result {
            Ok(d) => Exchange::Read(Box::new(d)),
            Err(e) => Exchange::Failed(id, e.to_string()),
        });
    });
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    let s = &mut app.sitemap;
    s.panel = open.then_some(panel);
    s.open_rule_select = None;
    if open && panel == Panel::Rules {
        let rules = s.rules.clone();
        s.set_rules_draft(rules);
    }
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

fn words_w(t: &Theme, words: &str) -> f32 {
    ui::text_w(Tokens::of(t).text.body.size, words)
}

fn control_w(t: &Theme, words: &str, has_icon: bool) -> f32 {
    let tk = Tokens::of(t);
    words_w(t, words) + 2.0 * tk.block + if has_icon { tk.icon + tk.gap } else { 0.0 }
}

// ---- Toolbar & scope rules editor --------------------------------------------------------

fn toolbar_view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sitemap;
    let compact = Size::of(width) == Size::Compact;

    let placeholder = if compact { SEARCH_SHORT } else { SEARCH_LONG };
    let search_w = if compact {
        (width - 2.0 * tk.inset - 2.0 * tk.control_h - 2.0 * tk.gap).max(120.0)
    } else {
        control_w(t, SEARCH_LONG, true).clamp(200.0, 320.0)
    };
    let search = ui::field(
        cx,
        "sitemap-search",
        "Filter site map",
        s.filter.text.clone(),
    )
    .placeholder(placeholder)
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|app: &mut App, _, v| edit_filter(app, |f| f.text = v))
    .build(cx)
    .w(search_w);

    let filter = (s.panel == Some(Panel::Filter)).then(|| filter_panel(app, cx));
    let rules_label = format!("Scope rules ({})", s.rules.len());
    let rec_oos = s.record_out_of_scope;
    let mut bar = ui::toolbar(TOOLBAR, width)
        .start(Item::new(search, search_w))
        .filter(
            cx,
            "sitemap-filter",
            s.filter.active() + usize::from(s.hide_empty),
            |s, on| set_panel(s, Panel::Filter, on),
            filter,
        )
        .more(
            MenuOption::new(rules_label)
                .icon(Builtin::Sliders)
                .on_press(|s: &mut App, _| set_panel(s, Panel::Rules, true)),
        )
        .more(
            MenuOption::new("Record out-of-scope traffic")
                .checked(rec_oos)
                .on_press(|app: &mut App, _| toggle_record_out_of_scope(app)),
        );
    if let Some(node) = s.selected_node() {
        let (hp, path) = (node.host_port.clone(), node.path.clone());
        bar = bar.more(
            MenuOption::new("Filter in History").on_press(move |app: &mut App, act| {
                filter_in_history(app, act, hp.clone(), path.clone());
            }),
        );
    }
    let mut out = bar.build(app, cx);
    if s.panel == Some(Panel::Rules) {
        out = out.child(rules_panel(app, cx, &format!("{TOOLBAR}-more"), width));
    }
    out
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let s = &app.sitemap;
    let f = &s.filter;
    let view = ui::option_list("sitemap-filter-view", "Show")
        .option(
            "sitemap-filter-in-scope",
            "In-scope items only",
            "Hide exchanges no scope rule includes.",
            f.in_scope_only,
        )
        .option(
            "sitemap-filter-hide-empty",
            "Hide empty folders",
            "Fold a folder with no requests of its own into its only child.",
            s.hide_empty,
        )
        .on_toggle(|app: &mut App, _, i, on| match i {
            0 => edit_filter(app, |f| f.in_scope_only = on),
            _ => {
                app.sitemap.hide_empty = on;
                app.sitemap.rebuild_visible();
            }
        })
        .build(cx);
    let mut status = ui::option_list("sitemap-filter-status", "Status");
    for c in StatusClass::ALL {
        status = status.option(
            format!("sitemap-filter-status-{}", c.key()),
            c.label(),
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
    let mut mime = ui::option_list("sitemap-filter-mime", "MIME type");
    for m in Mime::ALL {
        mime = mime.option(
            format!("sitemap-filter-mime-{}", m.label().to_ascii_lowercase()),
            m.label(),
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
    ui::popover_panel("sitemap-filter-panel", "sitemap-filter", "Filter")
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

/// The draft rules with each typed port applied: empty is any port, else 1-65535. A port
/// that is neither is an error naming the rule, so it never saves as "any port".
fn rules_with_ports(
    rules: &[ScopeRuleSpec],
    ports: &[String],
) -> Result<Vec<ScopeRuleSpec>, String> {
    rules
        .iter()
        .enumerate()
        .map(|(i, rule)| {
            let typed = ports.get(i).map_or("", |p| p.trim());
            let port = if typed.is_empty() {
                None
            } else {
                match typed.parse::<u16>() {
                    Ok(p) if p > 0 => Some(p),
                    _ => {
                        return Err(format!(
                            "Rule {}: port \"{typed}\" is not a number from 1 to 65535.",
                            i + 1
                        ));
                    }
                }
            };
            Ok(ScopeRuleSpec {
                port,
                ..rule.clone()
            })
        })
        .collect()
}

fn empty_rule() -> ScopeRuleSpec {
    ScopeRuleSpec {
        kind: ScopeRuleKind::Include,
        enabled: true,
        protocol: ScopeProtocol::Any,
        host: String::new(),
        host_regex: false,
        port: None,
        path: String::new(),
    }
}

/// The scope rules editor, hung under `anchor`; one line per rule when the pane gives it room.
fn rules_panel(app: &App, cx: &Cx, anchor: &str, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sitemap;
    let panel_w = (width - 2.0 * tk.inset).min(RULES_PANEL_W);
    let compact = panel_w < RULES_PANEL_W;

    let mut body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            ui::text::caption(
                t,
                "Include/exclude URL rules combine with Settings allow/deny hosts. Path is a regex matched from the start of the path.",
            )
            .max_lines(u32::MAX),
        );

    for (idx, rule) in s.rules_draft.iter().enumerate() {
        let kind_idx = match rule.kind {
            ScopeRuleKind::Include => 0,
            ScopeRuleKind::Exclude => 1,
        };
        let proto_idx = match rule.protocol {
            ScopeProtocol::Any => 0,
            ScopeProtocol::Http => 1,
            ScopeProtocol::Https => 2,
        };
        let port_text = s.rule_ports.get(idx).cloned().unwrap_or_default();
        let enabled_cb = Checkbox::new(format!("sitemap-rule-{idx}-on"), "On")
            .state(rule.enabled)
            .on_change(move |app: &mut App, _, c| {
                if let Some(r) = app.sitemap.rules_draft.get_mut(idx) {
                    r.enabled = c.is_on();
                }
            })
            .build(cx);
        let kind_sel = ui::select(&format!("sitemap-rule-{idx}-kind"), "Rule kind")
            .options(["Include", "Exclude"])
            .selected(Some(kind_idx))
            .open(s.open_rule_select == Some(RuleSelect::Kind(idx)))
            .on_open(move |app: &mut App, open| {
                app.sitemap.open_rule_select = open.then_some(RuleSelect::Kind(idx));
            })
            .on_choose(move |app: &mut App, choice| {
                if let Some(r) = app.sitemap.rules_draft.get_mut(idx) {
                    r.kind = if choice == 0 {
                        ScopeRuleKind::Include
                    } else {
                        ScopeRuleKind::Exclude
                    };
                }
            })
            .build(cx);
        let proto_sel = ui::select(&format!("sitemap-rule-{idx}-proto"), "Protocol")
            .options(["Any", "HTTP", "HTTPS"])
            .selected(Some(proto_idx))
            .open(s.open_rule_select == Some(RuleSelect::Protocol(idx)))
            .on_open(move |app: &mut App, open| {
                app.sitemap.open_rule_select = open.then_some(RuleSelect::Protocol(idx));
            })
            .on_choose(move |app: &mut App, choice| {
                if let Some(r) = app.sitemap.rules_draft.get_mut(idx) {
                    r.protocol = match choice {
                        1 => ScopeProtocol::Http,
                        2 => ScopeProtocol::Https,
                        _ => ScopeProtocol::Any,
                    };
                }
            })
            .build(cx);
        let host_field = ui::field(
            cx,
            &format!("sitemap-rule-{idx}-host"),
            "Host",
            rule.host.clone(),
        )
        .placeholder("shop.test")
        .on_change(move |app: &mut App, _, v| {
            if let Some(r) = app.sitemap.rules_draft.get_mut(idx) {
                r.host = v;
            }
        })
        .build(cx)
        .w(if compact { 140.0 } else { 180.0 });
        let regex_cb = Checkbox::new(format!("sitemap-rule-{idx}-regex"), "Regex")
            .state(rule.host_regex)
            .on_change(move |app: &mut App, _, c| {
                if let Some(r) = app.sitemap.rules_draft.get_mut(idx) {
                    r.host_regex = c.is_on();
                }
            })
            .build(cx);
        let port_field = ui::field(cx, &format!("sitemap-rule-{idx}-port"), "Port", port_text)
            .placeholder("any")
            .on_change(move |app: &mut App, _, v| {
                if let Some(p) = app.sitemap.rule_ports.get_mut(idx) {
                    *p = v;
                }
            })
            .build(cx)
            .w(72.0);
        let path_field = ui::field(
            cx,
            &format!("sitemap-rule-{idx}-path"),
            "Path regex",
            rule.path.clone(),
        )
        .placeholder("any path")
        .on_change(move |app: &mut App, _, v| {
            if let Some(r) = app.sitemap.rules_draft.get_mut(idx) {
                r.path = v;
            }
        })
        .build(cx)
        .w(if compact { 120.0 } else { 180.0 });
        let del_btn = ui::icon_button(
            cx,
            &format!("sitemap-rule-{idx}-del"),
            "Delete rule",
            Builtin::Trash,
        )
        .on_press(move |app: &mut App, _| {
            if idx < app.sitemap.rules_draft.len() {
                app.sitemap.rules_draft.remove(idx);
                if idx < app.sitemap.rule_ports.len() {
                    app.sitemap.rule_ports.remove(idx);
                }
                app.sitemap.open_rule_select = None;
            }
        })
        .build(cx);

        let rule_row = if compact {
            col()
                .w_full()
                .gap(space::XS)
                .child(
                    row()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(enabled_cb)
                        .child(kind_sel)
                        .child(proto_sel)
                        .child(del_btn),
                )
                .child(
                    row()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(host_field)
                        .child(regex_cb)
                        .child(port_field)
                        .child(path_field),
                )
        } else {
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(enabled_cb)
                .child(kind_sel)
                .child(proto_sel)
                .child(host_field)
                .child(regex_cb)
                .child(port_field)
                .child(path_field)
                .child(del_btn)
        };
        body = body.child(rule_row);
    }

    let footer = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::button(cx, "sitemap-rule-add", "Add rule", Kind::Quiet)
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| {
                    app.sitemap.rules_draft.push(empty_rule());
                    app.sitemap.rule_ports.push(String::new());
                })
                .build(cx),
        )
        .child(
            ui::button(cx, "sitemap-rule-save", "Save rules", Kind::Primary)
                .disabled(s.saving_rules)
                .on_press(|app: &mut App, _| {
                    match rules_with_ports(&app.sitemap.rules_draft, &app.sitemap.rule_ports) {
                        Ok(next) => persist_rules(app, next, "Scope rules saved".to_string()),
                        Err(e) => app.toast(Tone::Danger, format!("Scope was not saved: {e}")),
                    }
                })
                .build(cx),
        );
    if s.rules_draft.is_empty() {
        body = body.child(
            ui::text::body(t, "No rules yet: every host Settings allows is in scope.")
                .color(t.colors.text_muted),
        );
    }
    ui::popover_panel("sitemap-rules-panel", anchor, "Scope rules")
        .width(panel_w)
        .child(body.child(footer))
        .on_close(|app: &mut App, _| {
            app.sitemap.panel = None;
            app.sitemap.open_rule_select = None;
        })
        .build(cx)
}

// ---- Tree region -------------------------------------------------------------------------

fn tree_region(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.sitemap;

    let count = s.visible.len();
    let head = ui::section_header(
        cx,
        "sitemap-tree-head",
        "Site map",
        [ui::text::figure(t, s.rows.len().to_string())
            .color(t.colors.text_muted)
            .tooltip(format!("{} recorded requests", s.rows.len()))
            .shrink(0.0)],
    );

    let state = if !s.loaded && (s.loading || app.host.is_some()) {
        Some(ui::empty_state(
            cx,
            "sitemap-tree-loading",
            "Loading site map…",
            None,
            None,
        ))
    } else if let Some(e) = &s.load_error {
        Some(ui::empty_state(
            cx,
            "sitemap-tree-error",
            "The site map could not be read",
            Some(e),
            Some(
                ui::button(cx, "sitemap-tree-retry", "Retry", Kind::Quiet)
                    .on_press(|app: &mut App, _| reload(app))
                    .build(cx),
            ),
        ))
    } else if count == 0 {
        let (title, msg) = if s.rows.is_empty() {
            (
                "No recorded traffic yet",
                "Browse through the proxy and the hosts you visit show here.",
            )
        } else {
            ("No matching targets", "Clear the search, or the filter.")
        };
        Some(ui::empty_state(
            cx,
            "sitemap-tree-empty",
            title,
            Some(msg),
            None,
        ))
    } else {
        None
    };
    if let Some(state) = state {
        return col()
            .key("sitemap-tree-region")
            .w_full()
            .h_full()
            .child(head)
            .child(state);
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
        move |_app: &App, cx: &Cx, i| {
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
            let indent = tk.inset + (node.depth as f32) * space::LG;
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
            if node.findings > 0 {
                item = item.child(
                    ui::text::figure(t, node.findings.to_string())
                        .color(t.colors.danger)
                        .tooltip(format!("{} issues", node.findings))
                        .shrink(0.0),
                );
            }
            item.child(
                ui::text::figure(t, node.request_count.to_string())
                    .color(t.colors.text_muted)
                    .text_align(TextAlign::End)
                    .tooltip(format!("{} requests", node.request_count))
                    .w(COUNT_W)
                    .shrink(0.0),
            )
        },
    );

    col()
        .key("sitemap-tree-region")
        .w_full()
        .h_full()
        .child(head)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "sitemap-tree-scroll", ui::Surface::Island)
                .child(tree_list.w_full()),
        )
}

// ---- Requests table ----------------------------------------------------------------------

struct InspCol {
    id: &'static str,
    title: &'static str,
    width: f32,
    numeric: bool,
    keep: u8,
}

const INSP_COLS: [InspCol; 6] = [
    InspCol {
        id: "id",
        title: "#",
        width: 64.0,
        numeric: true,
        keep: 5,
    },
    InspCol {
        id: "method",
        title: "Method",
        width: 72.0,
        numeric: false,
        keep: 6,
    },
    InspCol {
        id: "path",
        title: "Path",
        width: 180.0,
        numeric: false,
        keep: 7,
    },
    InspCol {
        id: "status",
        title: "Status",
        width: 68.0,
        numeric: true,
        keep: 4,
    },
    InspCol {
        id: "tool",
        title: "Tool",
        width: 84.0,
        numeric: false,
        keep: 2,
    },
    InspCol {
        id: "issues",
        title: "Issues",
        width: 60.0,
        numeric: true,
        keep: 1,
    },
];

fn fit_inspector_cols(room: f32) -> Vec<(usize, f32)> {
    let mut cols: Vec<usize> = (0..INSP_COLS.len()).collect();
    let path_min = 120.0;
    let least = |cols: &[usize]| -> f32 {
        cols.iter()
            .map(|&i| if i == 2 { path_min } else { INSP_COLS[i].width })
            .sum()
    };
    while cols.len() > 2 && least(&cols) > room {
        if let Some(at) = (0..cols.len()).min_by_key(|&at| INSP_COLS[cols[at]].keep) {
            cols.remove(at);
        } else {
            break;
        }
    }
    let mut widths: Vec<(usize, f32)> = cols.iter().map(|&i| (i, INSP_COLS[i].width)).collect();
    let total: f32 = widths.iter().map(|(_, w)| w).sum();
    if let Some(at) = cols
        .iter()
        .position(|&i| i == 2)
        .or(cols.len().checked_sub(1))
    {
        let (_, w) = &mut widths[at];
        *w = (*w + room - total).max(path_min);
    }
    widths
}

fn requests_region(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let s = &app.sitemap;

    if s.selected_node().is_none() {
        return ui::empty_state(
            cx,
            "sitemap-inspector-empty",
            "Select a host or folder",
            Some("Its requests list here, newest first."),
            None,
        );
    }
    let requests: Rc<[SiteMapRow]> = Rc::from(s.selected_requests());
    let chosen_id = s.chosen_exchange();

    let cols: Rc<[(usize, f32)]> = Rc::from(fit_inspector_cols(width.max(240.0)));
    let min_w: f32 = cols.iter().map(|(_, w)| *w).sum();
    let ink = grid::Ink::of(t);

    let mut head_row = row()
        .role(Role::Row)
        .w_full()
        .min_w(min_w)
        .h(ink.row_h)
        .fill(ui::color::island(t))
        .align(Align::Center);
    for (d, &(ci, w)) in cols.iter().enumerate() {
        let c = &INSP_COLS[ci];
        head_row = head_row.child(grid::header_cell(&ink, d, w, c.title, c.numeric));
    }
    head_row = head_row.child(
        el().absolute()
            .left(0.0)
            .right(0.0)
            .bottom(0.0)
            .h(1.0)
            .fill(ink.line),
    );

    let row_count = requests.len();
    let req_list = list(
        "sitemap-inspector-grid",
        row_count,
        {
            let requests = Rc::clone(&requests);
            move |i| format!("sitemap-req-{}", requests[i].id)
        },
        move |_app: &App, cx: &Cx, i| {
            let t = cx.theme();
            let ink = grid::Ink::of(t);
            let r = &requests[i];
            let selected = chosen_id == Some(r.id);
            let id = r.id;
            let cells = cols.iter().enumerate().map(|(d, &(ci, w))| {
                let inner = match INSP_COLS[ci].id {
                    "id" => Some(
                        grid::data(&ink, r.id.to_string(), ink.muted).text_align(TextAlign::End),
                    ),
                    "method" => Some(grid::data(
                        &ink,
                        r.method.clone(),
                        theme::method_color(t, &r.method),
                    )),
                    "path" => {
                        Some(grid::data(&ink, r.path.clone(), ink.body).tooltip(r.path.clone()))
                    }
                    "status" => {
                        let s = if r.status_code > 0 {
                            r.status_code.to_string()
                        } else {
                            "—".to_string()
                        };
                        let c =
                            theme::status_color(t, (r.status_code > 0).then_some(r.status_code));
                        Some(grid::data(&ink, s, c).text_align(TextAlign::End))
                    }
                    "tool" => Some(grid::data(&ink, tool_label(r.tool), ink.muted)),
                    "issues" => (r.findings > 0).then(|| {
                        grid::data(&ink, r.findings.to_string(), t.colors.danger)
                            .text_align(TextAlign::End)
                    }),
                    _ => None,
                };
                grid::cell(&ink, d, w, inner)
            });
            grid::row_of(&ink, selected, None, min_w, cells)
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

    col()
        .key("sitemap-inspector-region")
        .w_full()
        .h_full()
        .child(head_row.shrink(0.0))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "sitemap-inspector-scroll", ui::Surface::Island)
                .child(req_list.w_full()),
        )
}

// ---- Request and response ----------------------------------------------------------------

fn message_well(cx: &Cx, key: &str, title: &str, text: &str, empty: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let copy = (!text.is_empty()).then(|| {
        let content = text.to_string();
        let label = format!("Copy {}", title.to_ascii_lowercase());
        ui::icon_button(cx, &format!("{key}-copy"), &label, Builtin::Copy)
            .on_press(move |app: &mut App, act| {
                act.copy(content.clone());
                app.toast(Tone::Neutral, "Copied.");
            })
            .build(cx)
            .tooltip(label)
    });
    let body = if text.is_empty() {
        col()
            .key(format!("{key}-empty"))
            .w_full()
            .grow(1.0)
            .h(0.0)
            .pad(tk.inset)
            .fill(ui::color::well(t))
            .center()
            .child(ui::text::body(t, empty).color(t.colors.text_muted))
    } else {
        ui::code_view(
            format!("{key}-view"),
            text.to_string(),
            ui::text_version(text),
        )
        .build(cx)
    };
    col()
        .key(key)
        .w_full()
        .h_full()
        .child(ui::section_header(cx, &format!("{key}-head"), title, copy))
        .child(body)
}

fn exchange_region(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let detail = match &app.sitemap.exchange {
        None => {
            return ui::empty_state(
                cx,
                "sitemap-exchange-empty",
                "No request chosen",
                Some("Choose a request above to read it and its response."),
                None,
            );
        }
        Some(Exchange::Loading(_)) => {
            return ui::empty_state(
                cx,
                "sitemap-exchange-loading",
                "Loading request…",
                None,
                None,
            );
        }
        Some(Exchange::Failed(id, e)) => {
            return ui::empty_state(
                cx,
                "sitemap-exchange-error",
                &format!("Request {id} could not be read"),
                Some(e),
                Some(
                    ui::button(cx, "sitemap-exchange-retry", "Retry", Kind::Quiet)
                        .on_press(|app: &mut App, _| load_chosen(app))
                        .build(cx),
                ),
            );
        }
        Some(Exchange::Read(d)) => d,
    };
    let request = message_well(
        cx,
        "sitemap-request",
        "Request",
        &detail.request_text,
        "No request stored.",
    );
    let response = message_well(
        cx,
        "sitemap-response",
        "Response",
        &detail.response_text,
        "No response was received.",
    );
    let sides = if Size::of(width) == Size::Compact {
        col()
            .child(request.h(0.0).grow(1.0))
            .child(ui::divider(t))
            .child(response.h(0.0).grow(1.0))
    } else {
        row()
            .child(request.w(0.0).grow(1.0))
            .child(ui::vdivider(t))
            .child(response.w(0.0).grow(1.0))
    };
    sides
        .key("sitemap-exchange")
        .w_full()
        .h_full()
        .on_context_menu_with(|app: &mut App, _, ev: ContextEvent| {
            app.sitemap.menu_target = Some(MenuTarget::Detail);
            app.sitemap.menu.open_at(ev.at);
        })
}

// ---- Message menu ------------------------------------------------------------------------

/// The message of row `id`, read in full when it is the one shown.
fn row_message(s: &State, id: i64) -> Option<Message> {
    if let Some(Exchange::Read(d)) = s.exchange.as_ref().filter(|x| x.id() == id) {
        return Some(Message::from_detail(d, SOURCE));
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
fn node_scope_action(node: &SiteMapNode) -> (&'static str, ScopeRuleKind, bool) {
    let with_path = node.path != "/";
    let label = match (with_path, node.in_scope) {
        (false, false) => "Add host to scope",
        (false, true) => "Remove host from scope",
        (true, false) => "Add path to scope",
        (true, true) => "Remove path from scope",
    };
    let kind = if node.in_scope {
        ScopeRuleKind::Exclude
    } else {
        ScopeRuleKind::Include
    };
    (label, kind, with_path)
}

fn node_scope_item(node: &SiteMapNode) -> MenuOption<App> {
    let (label, kind, with_path) = node_scope_action(node);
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
            let mut extra = vec![node_scope_item(node)];
            extra.push(
                MenuOption::new("Filter in History").on_press(move |app: &mut App, act| {
                    filter_in_history(app, act, hp.clone(), path.clone());
                }),
            );
            message::menu(app, cx, &msg, MenuKind::default().extra(extra))
        }
        Some(MenuTarget::Request(id)) => request_menu(app, cx, *id),
        Some(MenuTarget::Detail) => match &s.exchange {
            Some(Exchange::Read(d)) => request_menu(app, cx, d.record.id),
            _ => Vec::new(),
        },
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

/// The header's sub-tabs (`panes::subtabs`): the site map is one view.
pub fn subtabs(_app: &App) -> Vec<super::SubTab> {
    Vec::new()
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(_app: &mut App, _index: usize) {}

/// The island header's actions (`panes::header_actions`): open the chosen request in
/// Repeater, read the map again.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let chosen = app.sitemap.chosen_exchange();
    vec![
        ui::chrome_button("sitemap-insp-repeater", "Open in Repeater", Builtin::Send)
            .disabled(chosen.is_none())
            .on_press(move |app: &mut App, _| {
                if let Some(id) = chosen {
                    open_in_repeater(app, id);
                }
            })
            .build(cx)
            .tooltip("Open in Repeater"),
        ui::chrome_button("sitemap-refresh", "Reload site map", Builtin::Refresh)
            .disabled(app.sitemap.loading)
            .on_press(|app: &mut App, _| reload(app))
            .build(cx)
            .tooltip("Reload site map"),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.sitemap;
    let width = app.pane_width(cx, Pane::SiteMap);
    let compact = Size::of(width) == Size::Compact;
    // The tree beside the requests over the request view; over them when the pane is narrow.
    let split = ui::split(
        "sitemap-split",
        "Resize the tree",
        &s.tree_split,
        (width, app.below_toolbar(cx, Pane::SiteMap)),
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
    let right = ui::split(
        "sitemap-right-split",
        "Resize requests and the request view",
        &s.requests_ratio,
        split.layout().second,
    )
    .axis(ui::Axis::Vertical)
    .bounds(0.2, 0.8);
    let right_w = split.layout().second.0;
    let right = right.build(
        cx,
        requests_region(app, cx, right_w),
        exchange_region(app, cx, right_w),
        |app| &mut app.sitemap.requests_ratio,
    );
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

    col()
        .key("sitemap-pane")
        .w_full()
        .h_full()
        .child(toolbar_view(app, cx, width))
        .child(ui::divider(t))
        .child(regions)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_bad_scope_port_blocks_the_save_instead_of_meaning_any_port() {
        let rules = vec![empty_rule(), empty_rule(), empty_rule()];
        let ports = ["8443".to_string(), " ".to_string(), "70000".to_string()];
        let err = rules_with_ports(&rules, &ports).unwrap_err();
        assert!(err.starts_with("Rule 3: port \"70000\""), "{err}");
        assert!(rules_with_ports(&rules[..1], &["0".to_string()]).is_err());
        assert!(rules_with_ports(&rules[..1], &["8080/tcp".to_string()]).is_err());

        let saved = rules_with_ports(&rules[..2], &ports[..2]).unwrap();
        assert_eq!(saved[0].port, Some(8443));
        assert_eq!(saved[1].port, None);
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
        let rows = vec![
            // In scope through a rule, not an allowed host: the entry still removes it.
            row(1, 100, ("https", "shop.example", "/api/cart"), 200, true, 0),
            row(2, 200, ("https", "ads.example", "/track"), 200, false, 0),
        ];
        let tree = build_site_map(&rows, &MapFilter::default());
        let ads = tree.iter().find(|n| n.host_port == "ads.example").unwrap();
        let shop = tree.iter().find(|n| n.host_port == "shop.example").unwrap();
        assert_eq!(
            node_scope_action(shop),
            ("Remove host from scope", ScopeRuleKind::Exclude, false)
        );
        assert_eq!(
            node_scope_action(ads),
            ("Add host to scope", ScopeRuleKind::Include, false)
        );
        assert_eq!(
            node_scope_action(&shop.children[0]),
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

    #[test]
    fn scope_rules_persist_to_desktop_scope_kv() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let spec =
            scope_rule_for_node("https", "target.test", "/app", ScopeRuleKind::Include, true);
        let compiled = ScopeRule::try_from(spec.clone()).unwrap();
        let policy =
            ScopePolicy::new(vec!["target.test".into()], vec![], false).with_rules(vec![compiled]);
        save_desktop_scope(&store, &policy).unwrap();

        let raw = store.get_kv(DESKTOP_SCOPE_KV).unwrap().unwrap();
        let restored: StoredScope = serde_json::from_str(&raw).unwrap();
        assert_eq!(restored.allow, vec!["target.test"]);
        assert_eq!(restored.rules.len(), 1);
        assert_eq!(restored.rules[0].spec(), &spec);
    }
}

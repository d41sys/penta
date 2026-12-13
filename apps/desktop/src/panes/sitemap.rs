//! Site Map pane: origin → path target tree built from recorded traffic, with scope include/exclude
//! rules, out-of-scope recording toggle, and an exchange inspector that opens requests in Repeater
//! or filters them in HTTP History.
//!
//! Collapsible site hierarchy, live scope rules, and quick jumps into History and Repeater.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use penta_core::{
    Actor, EventKind, TrafficRecord, TrafficScheme, TrafficTool, WorkspaceEvent, WorkspaceStore,
};
use penta_policy::{ScopePolicy, ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec};
use serde::{Deserialize, Serialize};
use weft::kit::{Checkbox, ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{
    Act, Align, Builtin, ContextEvent, Cursor, Cx, El, Role, Theme, col, el, icon, list, row,
};

use crate::App;
use crate::host::Host;
use crate::panes::{Pane, history, repeater};
use crate::theme;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space};

/// Newest exchanges the site map reads; matches `target_cmds.rs`.
const SITE_MAP_ROW_LIMIT: usize = 10_000;
const DESKTOP_SCOPE_KV: &str = "desktop_scope";
const DESKTOP_CAPTURE_KV: &str = "desktop_capture";

const SEARCH_LONG: &str = "Filter by URL, method or status";
const SEARCH_SHORT: &str = "Filter site map";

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
    latest_status: u16,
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
pub fn build_site_map(
    rows: &[SiteMapRow],
    filter_text: &str,
    hide_out_of_scope: bool,
) -> Vec<SiteMapNode> {
    let needle = filter_text.trim().to_ascii_lowercase();
    let mut origins: Vec<SiteMapNode> = Vec::new();
    let mut origin_idx: HashMap<String, usize> = HashMap::new();

    for row in rows {
        if (hide_out_of_scope && !row.in_scope) || !row_matches(row, &needle) {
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

fn flatten_visible(
    nodes: &[SiteMapNode],
    expanded: &HashSet<String>,
    filtering: bool,
) -> Vec<VisibleNode> {
    fn walk(
        nodes: &[SiteMapNode],
        depth: usize,
        expanded: &HashSet<String>,
        filtering: bool,
        out: &mut Vec<VisibleNode>,
    ) {
        for node in nodes {
            out.push(VisibleNode {
                key: node.key.clone(),
                label: node.label.clone(),
                scheme: node.scheme,
                host_port: node.host_port.clone(),
                path: node.path.clone(),
                depth,
                has_children: !node.children.is_empty(),
                request_count: node.request_count,
                latest_status: node.latest_status,
                findings: node.findings,
                in_scope: node.in_scope,
            });
            if filtering || expanded.contains(&node.key) {
                walk(&node.children, depth + 1, expanded, filtering, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(nodes, 0, expanded, filtering, &mut out);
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

pub struct State {
    rows: Vec<SiteMapRow>,
    rows_by_id: HashMap<i64, usize>,
    tree: Vec<SiteMapNode>,
    visible: Rc<[VisibleNode]>,
    expanded: HashSet<String>,
    selected_key: Option<String>,
    selected_exchange: Option<i64>,
    filter_text: String,
    hide_out_of_scope: bool,
    record_out_of_scope: bool,
    rules: Vec<ScopeRuleSpec>,
    rules_draft: Vec<ScopeRuleSpec>,
    /// The port typed in each draft rule, kept as typed so a bad value stays visible and
    /// blocks the save instead of turning into "any port".
    rule_ports: Vec<String>,
    show_rules: bool,
    open_rule_select: Option<RuleSelect>,
    saving_rules: bool,
    loaded: bool,
    loading: bool,
    pending_reload: bool,
    menu: ContextMenuModel,
    menu_node_key: Option<String>,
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
            filter_text: String::new(),
            hide_out_of_scope: false,
            record_out_of_scope: false,
            rules: Vec::new(),
            rules_draft: Vec::new(),
            rule_ports: Vec::new(),
            show_rules: false,
            open_rule_select: None,
            saving_rules: false,
            loaded: false,
            loading: false,
            pending_reload: false,
            menu: ContextMenuModel::new(),
            menu_node_key: None,
        }
    }
}

impl State {
    fn rebuild_tree(&mut self) {
        self.tree = build_site_map(&self.rows, &self.filter_text, self.hide_out_of_scope);
        self.rebuild_visible();
    }

    fn rebuild_visible(&mut self) {
        let filtering = !self.filter_text.trim().is_empty();
        self.visible = Rc::from(flatten_visible(&self.tree, &self.expanded, filtering));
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
                s.rows_by_id = snap
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.id, i))
                    .collect();
                s.rows = snap.rows;
                s.rules = snap.rules.clone();
                if !s.show_rules {
                    s.set_rules_draft(snap.rules);
                }
                s.record_out_of_scope = snap.record_out_of_scope;
                s.rebuild_tree();
            }
            Err(e) => app.toast(Tone::Danger, format!("Site map failed to load: {e}")),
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
        s.filter_text.clone(),
    )
    .placeholder(placeholder)
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|app: &mut App, _, v| {
        app.sitemap.filter_text = v;
        app.sitemap.rebuild_tree();
    })
    .build(cx)
    .w(search_w);

    let hide_oos = s.hide_out_of_scope;
    let hide_chip = Item::new(
        ui::chip_toggle(cx, "sitemap-hide-oos", "Hide out of scope", hide_oos)
            .on_change(|app: &mut App, _, on| {
                app.sitemap.hide_out_of_scope = on;
                app.sitemap.rebuild_tree();
            })
            .build(cx),
        control_w(t, "Hide out of scope", false),
    )
    .fold(
        2,
        MenuOption::new("Hide out of scope")
            .checked(hide_oos)
            .on_press(|app: &mut App, _| {
                app.sitemap.hide_out_of_scope = !app.sitemap.hide_out_of_scope;
                app.sitemap.rebuild_tree();
            }),
    );

    let rec_oos = s.record_out_of_scope;
    let rec_chip = Item::new(
        ui::chip_toggle(cx, "sitemap-record-oos", "Record out-of-scope", rec_oos)
            .on_change(|app: &mut App, _, _| toggle_record_out_of_scope(app))
            .build(cx),
        control_w(t, "Record out-of-scope", false),
    )
    .fold(
        1,
        MenuOption::new("Record out-of-scope")
            .checked(rec_oos)
            .on_press(|app: &mut App, _| toggle_record_out_of_scope(app)),
    );

    let rules_label = format!("Scope rules ({})", s.rules.len());
    let show_rules = s.show_rules;
    let rules_chip = Item::new(
        ui::chip_toggle(cx, "sitemap-rules-btn", &rules_label, show_rules)
            .on_change(|app: &mut App, _, on| {
                app.sitemap.show_rules = on;
                if on {
                    let rules = app.sitemap.rules.clone();
                    app.sitemap.set_rules_draft(rules);
                }
                app.sitemap.open_rule_select = None;
            })
            .build(cx),
        control_w(t, &rules_label, false),
    )
    .fold(
        3,
        MenuOption::new(rules_label)
            .checked(show_rules)
            .on_press(|app: &mut App, _| {
                app.sitemap.show_rules = !app.sitemap.show_rules;
                if app.sitemap.show_rules {
                    let rules = app.sitemap.rules.clone();
                    app.sitemap.set_rules_draft(rules);
                }
                app.sitemap.open_rule_select = None;
            }),
    );

    let refresh = Item::new(
        ui::icon_button(cx, "sitemap-refresh", "Reload site map", Builtin::Refresh)
            .disabled(s.loading)
            .on_press(|app: &mut App, _| reload(app))
            .build(cx),
        tk.control_h,
    );

    ui::toolbar("sitemap-toolbar", width)
        .start(Item::new(search, search_w))
        .end(rec_chip)
        .end(hide_chip)
        .end(rules_chip)
        .end(refresh)
        .build(app, cx)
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

fn rules_panel(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sitemap;
    let compact = Size::of(width) == Size::Compact;

    let mut body = col()
        .key("sitemap-rules-panel")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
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
    body.child(footer)
}

// ---- Tree pane ---------------------------------------------------------------------------

fn tree_pane(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.sitemap;

    let count_text = format!("{} nodes · {} reqs", s.visible.len(), s.rows.len());
    let head = ui::section_header(
        cx,
        "sitemap-tree-head",
        "Target tree",
        [ui::text::caption(t, count_text.clone())
            .tooltip(count_text)
            .shrink(0.0)],
    );

    if s.visible.is_empty() {
        let (title, msg) = if s.rows.is_empty() {
            (
                "No recorded traffic yet",
                "Browse through the proxy to populate the site map.",
            )
        } else {
            (
                "No matching targets",
                "Clear or adjust the site map filter.",
            )
        };
        return col()
            .key("sitemap-tree-region")
            .w_full()
            .h_full()
            .child(head)
            .child(ui::empty_state(
                cx,
                "sitemap-tree-empty",
                title,
                Some(msg),
                None,
            ));
    }

    let visible = Rc::clone(&s.visible);
    let filtering = !s.filter_text.trim().is_empty();
    let expanded = s.expanded.clone();
    let selected_key = s.selected_key.clone();
    let count = visible.len();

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
            let status_color =
                theme::status_color(t, (node.latest_status > 0).then_some(node.latest_status));
            let status_str = if node.latest_status > 0 {
                node.latest_status.to_string()
            } else {
                "—".to_string()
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
                .gap(space::SM)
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
                    app.sitemap.menu_node_key = Some(key_ctx.clone());
                    app.sitemap.menu.open_at(ev.at);
                });
            if is_selected {
                item = item.fill(ui::color::selection(t));
            }
            item = item.child(chevron);
            if node.depth == 0 {
                let lock_color = if node.scheme == "https" {
                    t.colors.success
                } else {
                    t.colors.text_faint
                };
                item = item.child(
                    icon(Builtin::Lock)
                        .size(tk.text.label.size)
                        .color(lock_color)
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
            if node.in_scope && node.depth == 0 {
                item = item.child(ui::tag(cx, "In scope", Tone::Success).shrink(0.0));
            }
            if node.findings > 0 {
                item = item
                    .child(ui::tag(cx, format!("{}!", node.findings), Tone::Danger).shrink(0.0));
            }
            item = item
                .child(
                    ui::text::data(t, status_str)
                        .color(status_color)
                        .weight(ui::tokens::SEMIBOLD)
                        .shrink(0.0),
                )
                .child(
                    ui::text::figure(t, node.request_count.to_string())
                        .color(t.colors.text_muted)
                        .w(36.0)
                        .shrink(0.0),
                )
                .child(
                    el().absolute()
                        .left(0.0)
                        .right(0.0)
                        .bottom(0.0)
                        .h(1.0)
                        .fill(ui::color::hairline(t)),
                );
            item
        },
    );

    col()
        .key("sitemap-tree-region")
        .w_full()
        .h_full()
        .child(head)
        .child(
            col()
                .key("sitemap-tree-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(tree_list.w_full()),
        )
}

// ---- Inspector pane ----------------------------------------------------------------------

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

fn inspector_pane(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let s = &app.sitemap;

    let Some(node) = s.selected_node() else {
        return col()
            .key("sitemap-inspector-region")
            .w_full()
            .h_full()
            .child(ui::section_header(cx, "sitemap-insp-head", "Exchanges", []))
            .child(ui::empty_state(
                cx,
                "sitemap-inspector-empty",
                "Select a node",
                Some("Select a host or path to list its exchanges, open in Repeater, or adjust scope."),
                None,
            ));
    };

    let full_url = node_url(node.scheme, &node.host_port, &node.path);
    let scheme = node.scheme;
    let host_port = node.host_port.clone();
    let path = node.path.clone();
    let in_scope = node.in_scope;
    let with_path = path != "/";
    let requests: Rc<[SiteMapRow]> = Rc::from(s.selected_requests());
    let chosen_id = s
        .selected_exchange
        .filter(|id| requests.iter().any(|r| r.id == *id))
        .or_else(|| requests.first().map(|r| r.id));

    let scope_action_label = if in_scope { "Exclude" } else { "Include" };
    let scope_kind = if in_scope {
        ScopeRuleKind::Exclude
    } else {
        ScopeRuleKind::Include
    };
    let (hp_scope, path_scope) = (host_port.clone(), path.clone());
    let scope_btn = Item::new(
        ui::button(cx, "sitemap-insp-scope", scope_action_label, Kind::Quiet)
            .on_press(move |app: &mut App, _| {
                change_node_scope(app, scheme, &hp_scope, &path_scope, scope_kind, with_path);
            })
            .build(cx),
        control_w(t, scope_action_label, false),
    )
    .fold(
        2,
        MenuOption::new(if in_scope {
            "Remove from scope"
        } else {
            "Add to scope"
        })
        .on_press({
            let (hp, p) = (host_port.clone(), path.clone());
            move |app: &mut App, _| change_node_scope(app, scheme, &hp, &p, scope_kind, with_path)
        }),
    );

    let (hp_hist, path_hist) = (host_port.clone(), path.clone());
    let hist_btn = Item::new(
        ui::button(cx, "sitemap-insp-history", "Filter in History", Kind::Quiet)
            .on_press(move |app: &mut App, act| {
                filter_in_history(app, act, hp_hist.clone(), path_hist.clone());
            })
            .build(cx),
        control_w(t, "Filter in History", false),
    )
    .fold(
        1,
        MenuOption::new("Filter in History").on_press({
            let (hp, p) = (host_port.clone(), path.clone());
            move |app: &mut App, act| filter_in_history(app, act, hp.clone(), p.clone())
        }),
    );

    let rep_btn = Item::new(
        ui::button(
            cx,
            "sitemap-insp-repeater",
            "Open in Repeater",
            Kind::Primary,
        )
        .disabled(chosen_id.is_none())
        .on_press(move |app: &mut App, _| {
            if let Some(id) = chosen_id {
                open_in_repeater(app, id);
            }
        })
        .build(cx),
        control_w(t, "Open in Repeater", false),
    )
    .fold(
        3,
        MenuOption::new("Open in Repeater")
            .disabled(chosen_id.is_none())
            .on_press(move |app: &mut App, _| {
                if let Some(id) = chosen_id {
                    open_in_repeater(app, id);
                }
            }),
    );

    let url_w = (width * 0.35).clamp(100.0, 260.0);
    let url_el = ui::text::data(t, full_url.clone())
        .tooltip(full_url)
        .w(url_w)
        .min_w(0.0);

    let insp_bar = ui::toolbar("sitemap-inspector-bar", width)
        .start(Item::new(url_el, url_w))
        .end(scope_btn)
        .end(hist_btn)
        .end(rep_btn)
        .build(app, cx);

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
                        grid::data(&ink, format!("#{}", r.id), ink.muted)
                            .text_align(weft::TextAlign::End),
                    ),
                    "method" => Some(
                        grid::data(&ink, r.method.clone(), theme::method_color(t, &r.method))
                            .weight(ink.semibold),
                    ),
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
                        Some(
                            grid::data(&ink, s, c)
                                .weight(ink.semibold)
                                .text_align(weft::TextAlign::End),
                        )
                    }
                    "tool" => Some(grid::data(&ink, tool_label(r.tool), ink.muted)),
                    "issues" => (r.findings > 0).then(|| {
                        grid::data(&ink, r.findings.to_string(), t.colors.danger)
                            .weight(ink.semibold)
                            .text_align(weft::TextAlign::End)
                    }),
                    _ => None,
                };
                grid::cell(&ink, d, w, inner)
            });
            grid::row_of(&ink, selected, None, min_w, cells)
                .key(format!("sitemap-req-{id}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| {
                    app.sitemap.selected_exchange = Some(id);
                })
                .on_double_click(move |app: &mut App| open_in_repeater(app, id))
        },
    );

    col()
        .key("sitemap-inspector-region")
        .w_full()
        .h_full()
        .child(insp_bar)
        .child(ui::divider(t))
        .child(head_row.shrink(0.0))
        .child(
            col()
                .key("sitemap-inspector-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(req_list.w_full()),
        )
}

fn wrap_node_context_menu(app: &App, cx: &Cx, target: El<App>) -> El<App> {
    let node = app
        .sitemap
        .menu_node_key
        .as_deref()
        .and_then(|k| find_node(&app.sitemap.tree, k));
    let mut items = Vec::new();
    if let Some(node) = node {
        let scheme = node.scheme;
        let hp = node.host_port.clone();
        let path = node.path.clone();
        let is_origin = path == "/";
        let url = node_url(scheme, &hp, &path);

        items.push(MenuOption::new("Add host to scope").on_press({
            let (hp, p) = (hp.clone(), path.clone());
            move |app: &mut App, _| {
                change_node_scope(app, scheme, &hp, &p, ScopeRuleKind::Include, false);
            }
        }));
        items.push(MenuOption::new("Remove host from scope").on_press({
            let (hp, p) = (hp.clone(), path.clone());
            move |app: &mut App, _| {
                change_node_scope(app, scheme, &hp, &p, ScopeRuleKind::Exclude, false);
            }
        }));
        if !is_origin {
            items.push(MenuOption::new("Add path prefix to scope").on_press({
                let (hp, p) = (hp.clone(), path.clone());
                move |app: &mut App, _| {
                    change_node_scope(app, scheme, &hp, &p, ScopeRuleKind::Include, true);
                }
            }));
            items.push(MenuOption::new("Remove path prefix from scope").on_press({
                let (hp, p) = (hp.clone(), path.clone());
                move |app: &mut App, _| {
                    change_node_scope(app, scheme, &hp, &p, ScopeRuleKind::Exclude, true);
                }
            }));
        }
        items.push(MenuOption::separator());
        items.push(
            MenuOption::new("Copy URL").on_press(move |app: &mut App, act| {
                act.copy(url.clone());
                app.toast(Tone::Neutral, "URL copied");
            }),
        );
        items.push(
            MenuOption::new("Filter in History").on_press(move |app: &mut App, act| {
                filter_in_history(app, act, hp.clone(), path.clone());
            }),
        );
    }
    ContextMenu::new("sitemap-context-menu", target)
        .items(items)
        .bind(&app.sitemap.menu, |s: &mut App| &mut s.sitemap.menu)
        .build(cx)
}

// ---- Root view ---------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let width = app.pane_width(cx, Pane::SiteMap);
    let compact = app.pane_size(cx, Pane::SiteMap) == Size::Compact;
    let insp_w = if compact {
        width
    } else {
        (width * 0.56).max(240.0)
    };

    let tree = wrap_node_context_menu(app, cx, tree_pane(app, cx));
    let split = if compact {
        col()
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(tree.w_full().grow(48.0).h(0.0))
            .child(ui::divider(t))
            .child(inspector_pane(app, cx, insp_w).w_full().grow(52.0).h(0.0))
    } else {
        row()
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(tree.w(0.0).grow(44.0).h_full())
            .child(ui::vdivider(t))
            .child(inspector_pane(app, cx, insp_w).w(0.0).grow(56.0).h_full())
    };

    let mut root = col()
        .key("sitemap-pane")
        .w_full()
        .h_full()
        .child(toolbar_view(app, cx, width));

    if app.sitemap.show_rules {
        root = root
            .child(ui::divider(t))
            .child(rules_panel(app, cx, width));
    }

    root.child(ui::divider(t)).child(split)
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

        let tree = build_site_map(&rows, "", false);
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

        let in_scope_only = build_site_map(&rows, "", true);
        assert_eq!(in_scope_only.len(), 1);
        assert_eq!(in_scope_only[0].host_port, "shop.example");

        let by_status = build_site_map(&rows, "403", false);
        assert_eq!(by_status.len(), 1);
        assert_eq!(by_status[0].request_count, 1);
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

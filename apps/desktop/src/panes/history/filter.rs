//! The History filter as React's `lib/historyFilter.ts` has it: what the chips, the filter
//! panel and the HTTPQL bar set, how it becomes the store's `TrafficQueryFilter`, the short
//! summary of what differs from the default, and the saved filters.
//!
//! React keeps saved filters and the column choice in the web view's `localStorage`, which no
//! other process can read; this app keeps the same JSON under the same key names in the
//! workspace's key-value table instead.

use penta_core::TrafficTool;
use penta_core::store::{MimeClass, TrafficQueryFilter, TrafficSearch};
use serde::{Deserialize, Serialize};

pub const STATIC_EXTENSIONS: &str = "png jpg jpeg gif svg ico css js woff woff2 ttf map";
pub const WRITE_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

pub const MIME_CLASSES: [MimeClass; 7] = [
    MimeClass::Html,
    MimeClass::Script,
    MimeClass::Css,
    MimeClass::Json,
    MimeClass::Xml,
    MimeClass::Image,
    MimeClass::Other,
];

pub const FILTER_TOOLS: [TrafficTool; 10] = [
    TrafficTool::Proxy,
    TrafficTool::Repeater,
    TrafficTool::Intruder,
    TrafficTool::Scanner,
    TrafficTool::Crawler,
    TrafficTool::Sequencer,
    TrafficTool::Discovery,
    TrafficTool::Import,
    TrafficTool::Agent,
    TrafficTool::Authz,
];

pub fn tool_name(tool: TrafficTool) -> &'static str {
    match tool {
        TrafficTool::Proxy => "proxy",
        TrafficTool::Repeater => "repeater",
        TrafficTool::Intruder => "intruder",
        TrafficTool::Scanner => "scanner",
        TrafficTool::Crawler => "crawler",
        TrafficTool::Sequencer => "sequencer",
        TrafficTool::Discovery => "discovery",
        TrafficTool::Import => "import",
        TrafficTool::Agent => "agent",
        TrafficTool::Authz => "authz",
        TrafficTool::Unknown => "unknown",
    }
}

/// What the operator filters History by (`HistoryFilter`), stored in saved filters as React
/// stores it (camelCase JSON).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HistoryFilter {
    pub in_scope_only: bool,
    pub hide_without_response: bool,
    pub only_with_params: bool,
    /// Empty: every class.
    pub status_classes: Vec<u8>,
    pub mime_classes: Vec<MimeClass>,
    pub show_extensions: String,
    pub hide_extensions: String,
    pub search: String,
    pub search_regex: bool,
    pub search_case_sensitive: bool,
    pub search_negate: bool,
    pub tools: Vec<TrafficTool>,
    pub methods: Vec<String>,
    pub colors: Vec<String>,
    pub has_note: bool,
    /// HTTPQL, evaluated by the store; empty for none.
    pub expression: String,
}

/// Why the store would reject HTTPQL `expression` (as it words it), `None` when it parses or
/// is empty.
pub fn expression_error(expression: &str) -> Option<String> {
    let src = expression.trim();
    if src.is_empty() {
        return None;
    }
    penta_core::store::FilterExpr::parse(src).err()
}

/// Add `value`, or take it away when it is there; the order is kept.
pub fn toggle_in<T: PartialEq>(items: &mut Vec<T>, value: T) {
    match items.iter().position(|v| *v == value) {
        Some(at) => {
            items.remove(at);
        }
        None => items.push(value),
    }
}

/// `"png, .JPG  css"` -> `["png", "jpg", "css"]`.
pub fn parse_extension_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let ext = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        if !ext.is_empty() && !out.contains(&ext) {
            out.push(ext);
        }
    }
    out
}

impl HistoryFilter {
    /// The store's filter (`toNativeQuery`); the scope flag is [`HistoryFilter::in_scope_only`].
    pub fn to_native(&self) -> TrafficQueryFilter {
        TrafficQueryFilter {
            hide_without_response: self.hide_without_response,
            only_with_params: self.only_with_params,
            status_classes: self.status_classes.clone(),
            mime_classes: self.mime_classes.clone(),
            show_extensions: parse_extension_list(&self.show_extensions),
            hide_extensions: parse_extension_list(&self.hide_extensions),
            search: (!self.search.is_empty()).then(|| TrafficSearch {
                term: self.search.clone(),
                regex: self.search_regex,
                case_sensitive: self.search_case_sensitive,
                negate: self.search_negate,
            }),
            tools: self.tools.clone(),
            methods: self.methods.clone(),
            colors: self.colors.clone(),
            has_note: self.has_note,
            expression: Some(self.expression.trim().to_string()).filter(|e| !e.is_empty()),
            ..TrafficQueryFilter::default()
        }
    }

    pub fn hides_static(&self) -> bool {
        parse_extension_list(&self.hide_extensions) == parse_extension_list(STATIC_EXTENSIONS)
    }

    pub fn write_only(&self) -> bool {
        self.methods == WRITE_METHODS
    }

    /// `describeFilter`: a short label for every constraint that differs from the default.
    pub fn describe(&self) -> Vec<String> {
        let mut parts = Vec::new();
        if self.in_scope_only {
            parts.push("in scope".to_string());
        }
        if self.hide_without_response {
            parts.push("with response".to_string());
        }
        if self.only_with_params {
            parts.push("with params".to_string());
        }
        if !self.status_classes.is_empty() {
            let classes: Vec<String> = self
                .status_classes
                .iter()
                .map(|c| format!("{c}xx"))
                .collect();
            parts.push(classes.join("/"));
        }
        if !self.mime_classes.is_empty() {
            let m: Vec<&str> = self.mime_classes.iter().map(|m| m.as_db_str()).collect();
            parts.push(m.join("/"));
        }
        let show = parse_extension_list(&self.show_extensions);
        if !show.is_empty() {
            parts.push(format!("only .{}", show.join(" .")));
        }
        let hide = parse_extension_list(&self.hide_extensions);
        if !hide.is_empty() {
            parts.push(format!("hide .{}", hide.join(" .")));
        }
        if !self.search.is_empty() {
            let flags: Vec<&str> = [
                self.search_regex.then_some("regex"),
                self.search_case_sensitive.then_some("case"),
            ]
            .into_iter()
            .flatten()
            .collect();
            parts.push(format!(
                "{}\"{}\"{}",
                if self.search_negate { "not " } else { "" },
                self.search,
                if flags.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", flags.join(","))
                }
            ));
        }
        if !self.tools.is_empty() {
            let t: Vec<&str> = self.tools.iter().map(|&t| tool_name(t)).collect();
            parts.push(t.join("/"));
        }
        if !self.methods.is_empty() {
            parts.push(self.methods.join("/"));
        }
        if !self.colors.is_empty() {
            parts.push(format!("color {}", self.colors.join("/")));
        }
        if self.has_note {
            parts.push("has note".to_string());
        }
        if !self.expression.trim().is_empty() {
            parts.push(format!("code: {}", self.expression.trim()));
        }
        parts
    }
}

/// A saved whole filter (`FilterPreset`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FilterPreset {
    pub name: String,
    pub filter: HistoryFilter,
}

/// A saved HTTPQL expression (`SavedFilterExpression`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedExpression {
    pub name: String,
    pub expression: String,
}

fn workspace_part(workspace: &str) -> &str {
    if workspace.is_empty() {
        "default"
    } else {
        workspace
    }
}

pub fn presets_key(workspace: &str) -> String {
    format!("penta.history.presets.{}", workspace_part(workspace))
}

pub fn expressions_key(workspace: &str) -> String {
    format!(
        "penta.traffic.filterExpressions.{}",
        workspace_part(workspace)
    )
}

pub const COLUMNS_KEY: &str = "penta.history.columns";

/// `loadPresets`: entries without a name are dropped; a filter field that cannot be read takes
/// its default.
pub fn parse_presets(raw: &str) -> Vec<FilterPreset> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str(raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| {
            let name = item.get("name")?.as_str()?.to_string();
            if name.is_empty() {
                return None;
            }
            let filter = item.get("filter").map(normalize_filter).unwrap_or_default();
            Some(FilterPreset { name, filter })
        })
        .collect()
}

/// `normalizeFilter`: each field read on its own, unknown list entries dropped.
fn normalize_filter(raw: &serde_json::Value) -> HistoryFilter {
    let base = HistoryFilter::default();
    let b = |k: &str, d: bool| raw.get(k).and_then(serde_json::Value::as_bool).unwrap_or(d);
    let s = |k: &str| {
        raw.get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    fn list<T: for<'de> Deserialize<'de>>(raw: &serde_json::Value, k: &str) -> Vec<T> {
        raw.get(k)
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| serde_json::from_value(v.clone()).ok())
                    .collect()
            })
            .unwrap_or_default()
    }
    HistoryFilter {
        in_scope_only: b("inScopeOnly", base.in_scope_only),
        hide_without_response: b("hideWithoutResponse", false),
        only_with_params: b("onlyWithParams", false),
        status_classes: list::<u8>(raw, "statusClasses")
            .into_iter()
            .filter(|c| (1..=5).contains(c))
            .collect(),
        mime_classes: list(raw, "mimeClasses"),
        show_extensions: s("showExtensions"),
        hide_extensions: s("hideExtensions"),
        search: s("search"),
        search_regex: b("searchRegex", false),
        search_case_sensitive: b("searchCaseSensitive", false),
        search_negate: b("searchNegate", false),
        tools: list::<TrafficTool>(raw, "tools")
            .into_iter()
            .filter(|t| *t != TrafficTool::Unknown)
            .collect(),
        methods: list(raw, "methods"),
        colors: list(raw, "colors"),
        has_note: b("hasNote", false),
        expression: s("expression"),
    }
}

/// `loadSavedExpressions`.
pub fn parse_expressions(raw: &str) -> Vec<SavedExpression> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str(raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|v| serde_json::from_value::<SavedExpression>(v).ok())
        .filter(|s| !s.name.is_empty())
        .collect()
}

/// Insert or replace by name (`savePreset`, `saveExpression`): the entry goes last.
pub fn upsert<T>(list: &mut Vec<T>, entry: T, name: impl Fn(&T) -> &str) {
    let new_name = name(&entry).to_string();
    list.retain(|e| name(e) != new_name);
    list.push(entry);
}

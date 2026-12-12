//! HTTP History columns (length, MIME class, title, duration, extension) and the filtered,
//! sorted, paged traffic query behind the History and Logger grids.

use std::collections::{HashMap, HashSet};

use rusqlite::types::Value;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use super::traffic_filter::{ExchangeView, FilterExpr};
use super::{
    MAX_QUERY_LIMIT, StoreError, TrafficRecord, TrafficScheme, TrafficTool, WorkspaceStore,
    clamp_query_limit, map_traffic_row, truncate_fts_body,
};

pub(super) const MIGRATION_0012_NAME: &str = "0012_traffic_history_columns";
pub(super) const MIGRATION_0012_SQL: &str = r#"
ALTER TABLE traffic_exchanges ADD COLUMN response_length INTEGER;
ALTER TABLE traffic_exchanges ADD COLUMN mime_type TEXT NOT NULL DEFAULT '';
ALTER TABLE traffic_exchanges ADD COLUMN page_title TEXT NOT NULL DEFAULT '';
ALTER TABLE traffic_exchanges ADD COLUMN duration_ms INTEGER;
ALTER TABLE traffic_exchanges ADD COLUMN extension TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_traffic_status_id ON traffic_exchanges(status_code, id);
CREATE INDEX idx_traffic_mime_id ON traffic_exchanges(mime_type, id);
CREATE INDEX idx_traffic_host_id ON traffic_exchanges(host, id);
"#;

/// `has_params`: a query string or a stored request body.
const HAS_PARAMS_SQL: &str = "(instr(t.path, '?') > 0 OR t.request_blob_hash IS NOT NULL)";
const QUERY_FROM: &str =
    "FROM traffic_exchanges t LEFT JOIN traffic_annotations a ON a.traffic_id = t.id";
const QUERY_COLUMNS: &str = "t.id, t.timestamp_ms, t.method, t.host, t.path, t.status_code,
    t.request_blob_hash, t.response_blob_hash, t.request_headers_json, t.response_headers_json,
    t.scheme, t.tool, t.response_length, t.mime_type, t.page_title, t.duration_ms, t.extension,
    (instr(t.path, '?') > 0 OR t.request_blob_hash IS NOT NULL),
    COALESCE(a.color, ''), COALESCE(a.note, ''), COALESCE(a.bookmarked, 0),
    t.http_version, t.state, t.state_reason, COALESCE(a.tags_json, '[]')";
const MAX_PAGE_TITLE_CHARS: usize = 256;
const MAX_SEARCH_REGEX_BYTES: usize = 1 << 20;

/// Response content class derived from `Content-Type` (or a body sniff when it is missing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MimeClass {
    Html,
    Script,
    Css,
    Json,
    Xml,
    Image,
    Other,
}

impl MimeClass {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Script => "script",
            Self::Css => "css",
            Self::Json => "json",
            Self::Xml => "xml",
            Self::Image => "image",
            Self::Other => "other",
        }
    }

    fn from_db_str(raw: &str) -> Option<Self> {
        Some(match raw {
            "html" => Self::Html,
            "script" => Self::Script,
            "css" => Self::Css,
            "json" => Self::Json,
            "xml" => Self::Xml,
            "image" => Self::Image,
            "other" => Self::Other,
            _ => return None,
        })
    }

    /// Classify a response by its `Content-Type`; without one, sniff the start of the body.
    #[must_use]
    pub fn classify(content_type: Option<&str>, body: Option<&str>) -> Self {
        let essence = content_type
            .and_then(|ct| ct.split(';').next())
            .map(|ct| ct.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if essence.is_empty() {
            let head = body.map(str::trim_start).unwrap_or_default();
            let head = head.as_bytes();
            let head = head[..head.len().min(16)].to_ascii_lowercase();
            return if head.starts_with(b"<!doctype html") || head.starts_with(b"<html") {
                Self::Html
            } else if head.starts_with(b"<?xml") {
                Self::Xml
            } else if head.starts_with(b"{") {
                Self::Json
            } else {
                Self::Other
            };
        }
        if essence.starts_with("image/") {
            Self::Image
        } else if essence.contains("html") {
            Self::Html
        } else if essence.contains("javascript") || essence.contains("ecmascript") {
            Self::Script
        } else if essence.contains("css") {
            Self::Css
        } else if essence.contains("json") {
            Self::Json
        } else if essence.contains("xml") {
            Self::Xml
        } else {
            Self::Other
        }
    }
}

/// Text match over URL, headers and bodies of a traffic exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficSearch {
    pub term: String,
    pub regex: bool,
    pub case_sensitive: bool,
    /// Keep only the exchanges that do NOT match.
    pub negate: bool,
}

/// Server-side traffic filter. Empty lists mean "no constraint".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficQueryFilter {
    /// Restrict to these exact `host[:port]` values (`Some(vec![])` matches nothing).
    pub hosts: Option<Vec<String>>,
    /// Restrict to these exchange ids (`Some(vec![])` matches nothing).
    pub ids: Option<Vec<i64>>,
    /// Only exchanges with an id greater than this (History live tail).
    pub after_id: Option<i64>,
    pub hide_without_response: bool,
    pub only_with_params: bool,
    /// Status classes by hundreds digit: 1 = 1xx ... 5 = 5xx.
    pub status_classes: Vec<u8>,
    pub mime_classes: Vec<MimeClass>,
    /// Extensions without the leading dot, case-insensitive.
    pub show_extensions: Vec<String>,
    pub hide_extensions: Vec<String>,
    pub search: Option<TrafficSearch>,
    pub tools: Vec<TrafficTool>,
    /// HTTP methods to keep, case-insensitive.
    pub methods: Vec<String>,
    /// Annotation colors to keep.
    pub colors: Vec<String>,
    pub has_note: bool,
    /// Filter expression (see `traffic_filter`), applied after the other filters.
    pub expression: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficSortColumn {
    #[default]
    Id,
    Host,
    Method,
    Url,
    Params,
    Status,
    Length,
    Mime,
    Extension,
    Title,
    Tool,
    Tls,
    Version,
    Time,
    Duration,
    Color,
    Note,
}

impl TrafficSortColumn {
    const fn sql(self) -> &'static str {
        match self {
            Self::Id => "t.id",
            Self::Host => "t.host",
            Self::Method => "t.method",
            Self::Url => "t.host || t.path",
            Self::Params => HAS_PARAMS_SQL,
            Self::Status => "t.status_code",
            Self::Length => "t.response_length",
            Self::Mime => "t.mime_type",
            Self::Extension => "t.extension",
            Self::Title => "t.page_title",
            Self::Tool => "t.tool",
            Self::Tls => "t.scheme",
            Self::Version => "t.http_version",
            Self::Time => "t.timestamp_ms",
            Self::Duration => "t.duration_ms",
            Self::Color => "COALESCE(a.color, '')",
            Self::Note => "COALESCE(a.note, '')",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficSort {
    pub column: TrafficSortColumn,
    pub descending: bool,
}

impl Default for TrafficSort {
    fn default() -> Self {
        Self {
            column: TrafficSortColumn::Id,
            descending: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficPage {
    pub offset: u64,
    pub limit: usize,
}

impl Default for TrafficPage {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 100,
        }
    }
}

/// One History/Logger grid row: the stored exchange plus derived columns and its annotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficQueryRow {
    pub record: TrafficRecord,
    pub response_length: Option<u64>,
    pub mime_type: Option<MimeClass>,
    pub page_title: String,
    pub duration_ms: Option<u64>,
    pub extension: String,
    pub has_params: bool,
    pub color: String,
    pub note: String,
    pub bookmarked: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficQueryResult {
    pub rows: Vec<TrafficQueryRow>,
    /// Rows matching the filter, across all pages.
    pub total: u64,
}

impl WorkspaceStore {
    /// Distinct `host[:port]` values present in traffic, for scope evaluation by callers.
    pub fn list_traffic_hosts(&self) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT DISTINCT host FROM traffic_exchanges")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<Result<Vec<String>, _>>()?)
    }

    /// Filter, sort and page traffic for the History and Logger grids.
    ///
    /// # Errors
    /// `StoreError::InvalidInput` for a search regex that does not compile.
    pub fn query_traffic(
        &self,
        filter: &TrafficQueryFilter,
        sort: TrafficSort,
        page: TrafficPage,
    ) -> Result<TrafficQueryResult, StoreError> {
        self.query_traffic_where(filter, sort, page, None)
    }

    /// [`Self::query_traffic`] that also keeps only rows whose full URL
    /// (`scheme://host:port/path?query`) passes `keep_url`, such as a workspace scope check.
    ///
    /// # Errors
    /// `StoreError::InvalidInput` for a search regex that does not compile.
    pub fn query_traffic_where(
        &self,
        filter: &TrafficQueryFilter,
        sort: TrafficSort,
        page: TrafficPage,
        keep_url: Option<&dyn Fn(&str) -> bool>,
    ) -> Result<TrafficQueryResult, StoreError> {
        let search = match &filter.search {
            Some(search) if !search.term.is_empty() => {
                Some((compile_search(search)?, search.negate))
            }
            _ => None,
        };
        let expression = match filter.expression.as_deref().map(str::trim) {
            Some(src) if !src.is_empty() => Some(
                FilterExpr::parse(src)
                    .map_err(|e| StoreError::InvalidInput(format!("filter: {e}")))?,
            ),
            _ => None,
        };
        let (where_sql, args) = filter_sql(filter);
        let direction = if sort.descending { "DESC" } else { "ASC" };
        let order_sql = format!("{} {direction}, t.id {direction}", sort.column.sql());
        let limit = clamp_query_limit(page.limit);
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if search.is_none() && expression.is_none() && keep_url.is_none() {
            let total: i64 = conn.query_row(
                &format!("SELECT COUNT(*) {QUERY_FROM} {where_sql}"),
                rusqlite::params_from_iter(args.iter()),
                |row| row.get(0),
            )?;
            let paging = [
                Value::Integer(limit),
                Value::Integer(i64::try_from(page.offset).unwrap_or(i64::MAX)),
            ];
            let mut stmt = conn.prepare(&format!(
                "SELECT {QUERY_COLUMNS} {QUERY_FROM} {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?"
            ))?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(args.iter().chain(paging.iter())),
                    map_query_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(TrafficQueryResult {
                rows,
                total: u64::try_from(total).unwrap_or(0),
            });
        }

        let ordered = {
            let mut stmt = conn.prepare(&format!(
                "SELECT t.id, t.method, t.host, t.path, t.scheme, t.status_code, t.response_length,
                    t.mime_type, t.page_title, t.extension, t.tool, t.duration_ms, {HAS_PARAMS_SQL},
                    COALESCE(a.color, ''), COALESCE(a.note, ''), COALESCE(a.bookmarked, 0),
                    COALESCE(a.tags_json, '')
                 {QUERY_FROM} {where_sql} ORDER BY {order_sql}"
            ))?;
            stmt.query_map(rusqlite::params_from_iter(args.iter()), |row| {
                Ok(RowFields {
                    id: row.get(0)?,
                    method: row.get(1)?,
                    host: row.get(2)?,
                    path: row.get(3)?,
                    scheme: row.get(4)?,
                    status: row.get(5)?,
                    length: row.get(6)?,
                    mime: row.get(7)?,
                    title: row.get(8)?,
                    ext: row.get(9)?,
                    tool: row.get(10)?,
                    duration: row.get(11)?,
                    params: row.get::<_, i64>(12)? != 0,
                    color: row.get(13)?,
                    note: row.get(14)?,
                    bookmarked: row.get::<_, i64>(15)? != 0,
                    tags: row.get(16)?,
                })
            })?
            .collect::<Result<Vec<RowFields>, _>>()?
        };
        let candidates: HashSet<i64> = ordered.iter().map(|r| r.id).collect();
        let needs_text = expression.as_ref().is_some_and(FilterExpr::needs_text);
        let mut search_hits = HashSet::new();
        let mut texts: HashMap<i64, [String; 4]> = HashMap::new();
        if search.is_some() || needs_text {
            let mut stmt = conn.prepare(
                "SELECT traffic_id, method, host, path, req_headers, resp_headers, req_body_text, resp_body_text
                 FROM traffic_fts",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                if !candidates.contains(&id) {
                    continue;
                }
                if let Some((pattern, _)) = &search
                    && fts_row_matches(row, pattern)?
                {
                    search_hits.insert(id);
                }
                if needs_text {
                    let text = |i: usize| -> rusqlite::Result<String> {
                        Ok(row.get::<_, Option<String>>(i)?.unwrap_or_default())
                    };
                    texts.insert(id, [text(4)?, text(5)?, text(6)?, text(7)?]);
                }
            }
        }
        let kept: Vec<i64> = ordered
            .iter()
            .filter(|r| keep_url.is_none_or(|keep| keep(&row_url(r))))
            .filter(|r| {
                search
                    .as_ref()
                    .is_none_or(|(_, negate)| search_hits.contains(&r.id) != *negate)
            })
            .filter(|r| {
                expression.as_ref().is_none_or(|expr| {
                    let [rh, sh, rb, sb] = texts.get(&r.id).map_or(EMPTY_TEXTS, |t| {
                        [t[0].as_str(), t[1].as_str(), t[2].as_str(), t[3].as_str()]
                    });
                    expr.matches(&ExchangeView {
                        id: r.id,
                        method: &r.method,
                        host: &r.host,
                        path: &r.path,
                        scheme: &r.scheme,
                        status: r.status,
                        length: r.length,
                        mime: &r.mime,
                        title: &r.title,
                        ext: &r.ext,
                        tool: &r.tool,
                        duration: r.duration,
                        params: r.params,
                        color: &r.color,
                        note: &r.note,
                        bookmarked: r.bookmarked,
                        tags: &r.tags,
                        req_headers: rh,
                        resp_headers: sh,
                        req_body: rb,
                        resp_body: sb,
                    })
                })
            })
            .map(|r| r.id)
            .collect();
        let page_ids: Vec<i64> = kept
            .iter()
            .copied()
            .skip(usize::try_from(page.offset).unwrap_or(usize::MAX))
            .take(usize::try_from(limit).unwrap_or(MAX_QUERY_LIMIT))
            .collect();
        let mut by_id = HashMap::with_capacity(page_ids.len());
        if !page_ids.is_empty() {
            let placeholders = vec!["?"; page_ids.len()].join(", ");
            let mut stmt = conn.prepare(&format!(
                "SELECT {QUERY_COLUMNS} {QUERY_FROM} WHERE t.id IN ({placeholders})"
            ))?;
            for row in stmt.query_map(rusqlite::params_from_iter(page_ids.iter()), map_query_row)? {
                let row = row?;
                by_id.insert(row.record.id, row);
            }
        }
        Ok(TrafficQueryResult {
            rows: page_ids.iter().filter_map(|id| by_id.remove(id)).collect(),
            total: u64::try_from(kept.len()).unwrap_or(u64::MAX),
        })
    }
}

const EMPTY_TEXTS: [&str; 4] = ["", "", "", ""];

/// Full URL of a row; rows recorded without a known scheme count as https on port 443, else http.
fn row_url(r: &RowFields) -> String {
    let scheme = TrafficScheme::from_scheme(&r.scheme)
        .as_http_str()
        .unwrap_or(if r.host.ends_with(":443") {
            "https"
        } else {
            "http"
        });
    format!("{scheme}://{}{}", r.host, r.path)
}

/// Exchange columns a filter expression can read.
struct RowFields {
    id: i64,
    method: String,
    host: String,
    path: String,
    scheme: String,
    status: i64,
    length: Option<i64>,
    mime: String,
    title: String,
    ext: String,
    tool: String,
    duration: Option<i64>,
    params: bool,
    color: String,
    note: String,
    bookmarked: bool,
    tags: String,
}

fn map_query_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrafficQueryRow> {
    let non_negative = |v: Option<i64>| v.and_then(|v| u64::try_from(v).ok());
    Ok(TrafficQueryRow {
        record: map_traffic_row(row)?,
        response_length: non_negative(row.get(12)?),
        mime_type: MimeClass::from_db_str(row.get_ref(13)?.as_str()?),
        page_title: row.get(14)?,
        duration_ms: non_negative(row.get(15)?),
        extension: row.get(16)?,
        has_params: row.get::<_, i64>(17)? != 0,
        color: row.get(18)?,
        note: row.get(19)?,
        bookmarked: row.get::<_, i64>(20)? != 0,
        tags: serde_json::from_str(row.get_ref(24)?.as_str()?).unwrap_or_default(),
    })
}

/// Build the `WHERE` clause and its positional arguments for every non-search filter.
fn filter_sql(filter: &TrafficQueryFilter) -> (String, Vec<Value>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut args: Vec<Value> = Vec::new();
    let mut push_in = |expr: &str, negate: bool, values: Vec<Value>| {
        if values.is_empty() {
            if !negate {
                clauses.push("0".to_string());
            }
            return;
        }
        let placeholders = vec!["?"; values.len()].join(", ");
        let op = if negate { "NOT IN" } else { "IN" };
        clauses.push(format!("{expr} {op} ({placeholders})"));
        args.extend(values);
    };
    let extensions = |items: &[String]| -> Vec<Value> {
        items
            .iter()
            .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .map(Value::Text)
            .collect()
    };
    let texts = |items: &[String]| items.iter().cloned().map(Value::Text).collect();

    if let Some(hosts) = &filter.hosts {
        push_in("t.host", false, texts(hosts));
    }
    if let Some(ids) = &filter.ids {
        push_in(
            "t.id",
            false,
            ids.iter().map(|&id| Value::Integer(id)).collect(),
        );
    }
    if !filter.status_classes.is_empty() {
        let classes = filter
            .status_classes
            .iter()
            .map(|&c| Value::Integer(i64::from(c)))
            .collect();
        push_in("(t.status_code / 100)", false, classes);
    }
    if !filter.mime_classes.is_empty() {
        let mimes = filter
            .mime_classes
            .iter()
            .map(|m| Value::Text(m.as_db_str().to_string()))
            .collect();
        push_in("t.mime_type", false, mimes);
    }
    let show = extensions(&filter.show_extensions);
    if !show.is_empty() {
        push_in("t.extension", false, show);
    }
    let hide = extensions(&filter.hide_extensions);
    if !hide.is_empty() {
        push_in("t.extension", true, hide);
    }
    if !filter.methods.is_empty() {
        let methods = filter
            .methods
            .iter()
            .map(|m| Value::Text(m.trim().to_ascii_uppercase()))
            .collect();
        push_in("upper(t.method)", false, methods);
    }
    if !filter.tools.is_empty() {
        let tools = filter
            .tools
            .iter()
            .map(|t| Value::Text(t.as_db_str().to_string()))
            .collect();
        push_in("t.tool", false, tools);
    }
    if !filter.colors.is_empty() {
        push_in("a.color", false, texts(&filter.colors));
    }
    if filter.hide_without_response {
        clauses.push("t.status_code > 0".to_string());
    }
    if filter.only_with_params {
        clauses.push(HAS_PARAMS_SQL.to_string());
    }
    if filter.has_note {
        clauses.push("COALESCE(a.note, '') <> ''".to_string());
    }
    if let Some(after_id) = filter.after_id {
        clauses.push("t.id > ?".to_string());
        args.push(Value::Integer(after_id));
    }

    if clauses.is_empty() {
        (String::new(), args)
    } else {
        (format!("WHERE {}", clauses.join(" AND ")), args)
    }
}

fn compile_search(search: &TrafficSearch) -> Result<regex::bytes::Regex, StoreError> {
    let pattern = if search.regex {
        search.term.clone()
    } else {
        regex::escape(&search.term)
    };
    regex::bytes::RegexBuilder::new(&pattern)
        .case_insensitive(!search.case_sensitive)
        .size_limit(MAX_SEARCH_REGEX_BYTES)
        .build()
        .map_err(|err| StoreError::InvalidInput(format!("search pattern: {err}")))
}

/// Whether any indexed text of a `traffic_fts` row (columns 1..=7) matches, plus `host + path`
/// so a pasted URL fragment spanning both still hits.
fn fts_row_matches(
    row: &rusqlite::Row<'_>,
    pattern: &regex::bytes::Regex,
) -> rusqlite::Result<bool> {
    let text = |idx: usize| -> rusqlite::Result<&[u8]> {
        Ok(match row.get_ref(idx)? {
            rusqlite::types::ValueRef::Text(bytes) => bytes,
            _ => &[],
        })
    };
    for idx in 1..=7 {
        if pattern.is_match(text(idx)?) {
            return Ok(true);
        }
    }
    let url = [text(2)?, text(3)?].concat();
    Ok(pattern.is_match(&url))
}

/// History columns derived from a stored exchange.
pub(super) struct TrafficDerived {
    pub(super) response_length: Option<i64>,
    pub(super) mime_type: Option<MimeClass>,
    pub(super) page_title: String,
    pub(super) extension: String,
}

impl TrafficDerived {
    pub(super) fn mime_db_str(&self) -> &'static str {
        self.mime_type.map_or("", MimeClass::as_db_str)
    }
}

/// Derive History columns. `body` is `None` when the response text is not at hand (backfill
/// first pass): length then comes only from `Content-Length`, and no title or sniff is done.
pub(super) fn derive_traffic_metadata(
    path: &str,
    status_code: u16,
    response_headers_json: &str,
    body: Option<&str>,
) -> TrafficDerived {
    let extension = path_extension(path);
    if status_code == 0 {
        return TrafficDerived {
            response_length: None,
            mime_type: None,
            page_title: String::new(),
            extension,
        };
    }
    let headers = crate::HeaderList::from_json(response_headers_json).unwrap_or_default();
    let header = |name: &str| headers.get(name);
    let response_length = header("content-length")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .or_else(|| body.and_then(|b| i64::try_from(b.len()).ok()));
    let mime = MimeClass::classify(header("content-type"), body);
    let page_title = match (mime, body) {
        (MimeClass::Html, Some(body)) => extract_html_title(body),
        _ => String::new(),
    };
    TrafficDerived {
        response_length,
        mime_type: Some(mime),
        page_title,
        extension,
    }
}

/// Lowercased file extension of the last path segment, ignoring query and fragment.
fn path_extension(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let segment = path.rsplit('/').next().unwrap_or_default();
    match segment.rsplit_once('.') {
        Some((_, ext))
            if !ext.is_empty()
                && ext.len() <= 16
                && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            ext.to_ascii_lowercase()
        }
        _ => String::new(),
    }
}

/// Text of the first `<title>` element, whitespace-collapsed and capped.
fn extract_html_title(body: &str) -> String {
    let body = truncate_fts_body(body, 65_536);
    // ASCII lowercasing keeps byte offsets, so indexes found in `lower` are valid in `body`.
    let lower = body.to_ascii_lowercase();
    let mut from = 0;
    let content_start = loop {
        let Some(rel) = lower[from..].find("<title") else {
            return String::new();
        };
        let after = from + rel + "<title".len();
        match lower.as_bytes().get(after) {
            Some(b'>') => break after + 1,
            Some(b) if b.is_ascii_whitespace() => match lower[after..].find('>') {
                Some(close) => break after + close + 1,
                None => return String::new(),
            },
            _ => from = after,
        }
    };
    let content_end = lower[content_start..]
        .find("</title")
        .map_or(body.len(), |rel| content_start + rel);
    let collapsed = body[content_start..content_end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    collapsed.chars().take(MAX_PAGE_TITLE_CHARS).collect()
}

/// Fill History columns for rows captured before migration 0012. Headers give MIME and length;
/// one pass over the FTS bodies then adds titles, body sniffs and missing lengths.
pub(super) fn backfill_traffic_metadata(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction()?;
    let rows = {
        let mut stmt = tx.prepare(
            "SELECT id, path, status_code, response_headers_json FROM traffic_exchanges",
        )?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                u16::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    {
        let mut update = tx.prepare(
            "UPDATE traffic_exchanges
             SET response_length = ?2, mime_type = ?3, page_title = ?4, extension = ?5
             WHERE id = ?1",
        )?;
        let mut write = |id: i64, derived: &TrafficDerived| {
            update.execute(params![
                id,
                derived.response_length,
                derived.mime_db_str(),
                derived.page_title,
                derived.extension
            ])
        };
        let mut needs_body: HashMap<i64, (String, u16, String)> = HashMap::new();
        for (id, path, status, headers) in rows {
            let derived = derive_traffic_metadata(&path, status, &headers, None);
            write(id, &derived)?;
            if status != 0
                && (derived.response_length.is_none()
                    || matches!(derived.mime_type, Some(MimeClass::Html | MimeClass::Other)))
            {
                needs_body.insert(id, (path, status, headers));
            }
        }
        if !needs_body.is_empty() {
            let mut bodies = tx.prepare("SELECT traffic_id, resp_body_text FROM traffic_fts")?;
            let mut fts_rows = bodies.query([])?;
            while let Some(row) = fts_rows.next()? {
                let id: i64 = row.get(0)?;
                if let Some((path, status, headers)) = needs_body.get(&id) {
                    let body: String = row.get(1)?;
                    write(
                        id,
                        &derive_traffic_metadata(path, *status, headers, Some(&body)),
                    )?;
                }
            }
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{MIGRATION_LEDGER_SQL, MIGRATIONS, apply_migration};
    use super::*;
    use crate::store::{TrafficAnnotationPatch, TrafficAnnotationRecord, TrafficScheme};

    fn headers(content_type: &str) -> String {
        serde_json::json!({ "Content-Type": content_type }).to_string()
    }

    struct Seed<'a> {
        host: &'a str,
        path: &'a str,
        status: u16,
        tool: TrafficTool,
        content_type: &'a str,
        body: &'a str,
        duration_ms: Option<u64>,
        ts: i64,
    }

    fn record(store: &WorkspaceStore, seed: &Seed<'_>) -> Result<i64, StoreError> {
        store.record_traffic_timed(
            &TrafficRecord {
                id: 0,
                timestamp_ms: seed.ts,
                method: "GET".to_string(),
                host: seed.host.to_string(),
                path: seed.path.to_string(),
                status_code: seed.status,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{\"X-Trace\":\"abc\"}".to_string(),
                response_headers_json: if seed.status == 0 {
                    "{}".to_string()
                } else {
                    headers(seed.content_type)
                },
                scheme: TrafficScheme::Https,
                tool: seed.tool,
                http_version: String::new(),
                state: crate::TrafficState::Complete,
                state_reason: String::new(),
            },
            "",
            seed.body,
            seed.duration_ms,
        )
    }

    /// Mixed history: ids 1..=6 in this order.
    fn seeded() -> Result<WorkspaceStore, StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let seeds = [
            Seed {
                host: "shop.test",
                path: "/",
                status: 200,
                tool: TrafficTool::Proxy,
                content_type: "text/html; charset=utf-8",
                body: "<html><head><title>\n  Juice   Shop &amp; Co </title></head></html>",
                duration_ms: Some(40),
                ts: 1_000,
            },
            Seed {
                host: "shop.test",
                path: "/main.JS?v=3",
                status: 200,
                tool: TrafficTool::Proxy,
                content_type: "application/javascript",
                body: "console.log('secret-token')",
                duration_ms: Some(5),
                ts: 1_001,
            },
            Seed {
                host: "shop.test",
                path: "/api/users?id=7",
                status: 403,
                tool: TrafficTool::Repeater,
                content_type: "application/json",
                body: "{\"error\":\"Forbidden\"}",
                duration_ms: Some(120),
                ts: 1_002,
            },
            Seed {
                host: "cdn.other",
                path: "/logo.png",
                status: 304,
                tool: TrafficTool::Proxy,
                content_type: "image/png",
                body: "",
                duration_ms: None,
                ts: 1_003,
            },
            Seed {
                host: "shop.test",
                path: "/api/crash",
                status: 500,
                tool: TrafficTool::Intruder,
                content_type: "text/plain",
                body: "stack trace SECRET-TOKEN",
                duration_ms: Some(900),
                ts: 1_004,
            },
            Seed {
                host: "shop.test",
                path: "/timeout",
                status: 0,
                tool: TrafficTool::Scanner,
                content_type: "",
                body: "",
                duration_ms: None,
                ts: 1_005,
            },
        ];
        for seed in &seeds {
            record(&store, seed)?;
        }
        Ok(store)
    }

    fn ids(result: &TrafficQueryResult) -> Vec<i64> {
        result.rows.iter().map(|r| r.record.id).collect()
    }

    fn query(
        store: &WorkspaceStore,
        filter: TrafficQueryFilter,
    ) -> Result<TrafficQueryResult, StoreError> {
        store.query_traffic(&filter, TrafficSort::default(), TrafficPage::default())
    }

    #[test]
    fn insert_derives_history_columns() -> Result<(), StoreError> {
        let store = seeded()?;
        let rows = query(&store, TrafficQueryFilter::default())?.rows;
        let by_id = |id: i64| rows.iter().find(|r| r.record.id == id);
        let Some(home) = by_id(1) else {
            panic!("row 1 missing");
        };
        assert_eq!(home.mime_type, Some(MimeClass::Html));
        assert_eq!(home.page_title, "Juice Shop & Co");
        assert_eq!(home.duration_ms, Some(40));
        assert_eq!(home.response_length, Some(66));
        assert!(!home.has_params);
        let Some(script) = by_id(2) else {
            panic!("row 2 missing");
        };
        assert_eq!(script.mime_type, Some(MimeClass::Script));
        assert_eq!(script.extension, "js");
        assert!(script.has_params);
        assert_eq!(script.page_title, "");
        let Some(no_response) = by_id(6) else {
            panic!("row 6 missing");
        };
        assert_eq!(no_response.mime_type, None);
        assert_eq!(no_response.response_length, None);
        Ok(())
    }

    #[test]
    fn after_id_keeps_newer_rows_and_counts_them() -> Result<(), StoreError> {
        let store = seeded()?;
        let tail = query(
            &store,
            TrafficQueryFilter {
                after_id: Some(4),
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&tail), vec![6, 5]);
        assert_eq!(tail.total, 2);
        Ok(())
    }

    #[test]
    fn filters_combine() -> Result<(), StoreError> {
        let store = seeded()?;
        let all = query(&store, TrafficQueryFilter::default())?;
        assert_eq!(all.total, 6);
        assert_eq!(ids(&all), vec![6, 5, 4, 3, 2, 1]);

        let answered = query(
            &store,
            TrafficQueryFilter {
                hide_without_response: true,
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&answered), vec![5, 4, 3, 2, 1]);

        let errors = query(
            &store,
            TrafficQueryFilter {
                status_classes: vec![4, 5],
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&errors), vec![5, 3]);

        let mimes = query(
            &store,
            TrafficQueryFilter {
                mime_classes: vec![MimeClass::Html, MimeClass::Image],
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&mimes), vec![4, 1]);

        let hidden_static = query(
            &store,
            TrafficQueryFilter {
                hide_extensions: vec![".PNG".to_string(), "js".to_string()],
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&hidden_static), vec![6, 5, 3, 1]);

        let only_js = query(
            &store,
            TrafficQueryFilter {
                show_extensions: vec!["js".to_string()],
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&only_js), vec![2]);

        let tools = query(
            &store,
            TrafficQueryFilter {
                tools: vec![TrafficTool::Repeater, TrafficTool::Intruder],
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&tools), vec![5, 3]);

        let scoped = query(
            &store,
            TrafficQueryFilter {
                hosts: Some(vec!["cdn.other".to_string()]),
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&scoped), vec![4]);
        let nothing_in_scope = query(
            &store,
            TrafficQueryFilter {
                hosts: Some(Vec::new()),
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(nothing_in_scope.total, 0);

        let params_only = query(
            &store,
            TrafficQueryFilter {
                only_with_params: true,
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&params_only), vec![3, 2]);

        let method = |m: &str| {
            query(
                &store,
                TrafficQueryFilter {
                    methods: vec![m.to_string()],
                    ..TrafficQueryFilter::default()
                },
            )
        };
        assert_eq!(method("get")?.total, 6);
        assert_eq!(method("POST")?.total, 0);
        Ok(())
    }

    #[test]
    fn annotation_filters_use_color_and_note() -> Result<(), StoreError> {
        let store = seeded()?;
        let annotate = |traffic_id: i64, color: &str, note: &str| {
            store.upsert_traffic_annotation(&TrafficAnnotationRecord {
                traffic_id,
                color: color.to_string(),
                bookmarked: false,
                tags: Vec::new(),
                note: note.to_string(),
                updated_at_ms: 1,
            })
        };
        annotate(3, "danger", "IDOR candidate")?;
        annotate(4, "ok", "")?;
        let red = query(
            &store,
            TrafficQueryFilter {
                colors: vec!["danger".to_string()],
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&red), vec![3]);
        assert_eq!(red.rows[0].note, "IDOR candidate");
        let noted = query(
            &store,
            TrafficQueryFilter {
                has_note: true,
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&noted), vec![3]);
        Ok(())
    }

    #[test]
    fn annotation_patches_persist_across_reopen_and_keep_other_fields() -> Result<(), StoreError> {
        let dir = std::env::temp_dir().join(format!(
            "penta-annotation-patch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir)?;
        let db = dir.join("workspace.db");
        let row = |rows: &[TrafficQueryRow], id: i64| {
            rows.iter().find(|r| r.record.id == id).map(|r| {
                (
                    r.color.clone(),
                    r.note.clone(),
                    r.bookmarked,
                    r.tags.clone(),
                )
            })
        };
        {
            let store = WorkspaceStore::open(&db)?;
            for (ts, path) in [(1_000, "/a"), (1_001, "/b"), (1_002, "/c")] {
                record(
                    &store,
                    &Seed {
                        host: "shop.test",
                        path,
                        status: 200,
                        tool: TrafficTool::Proxy,
                        content_type: "text/plain",
                        body: "",
                        duration_ms: None,
                        ts,
                    },
                )?;
            }
            let color = |c: &str| TrafficAnnotationPatch {
                color: Some(c.to_string()),
                ..TrafficAnnotationPatch::default()
            };
            store.patch_traffic_annotations(&[1, 2], &color("red"), 10)?;
            store.patch_traffic_annotations(
                &[1],
                &TrafficAnnotationPatch {
                    note: Some("  IDOR candidate ".to_string()),
                    bookmarked: Some(true),
                    tags: Some(vec![
                        " authz ".to_string(),
                        String::new(),
                        "idor".to_string(),
                    ]),
                    ..TrafficAnnotationPatch::default()
                },
                11,
            )?;
            // Tags alone keep an annotation alive; an empty list then removes them.
            store.patch_traffic_annotations(
                &[3],
                &TrafficAnnotationPatch {
                    tags: Some(vec!["later".to_string()]),
                    ..TrafficAnnotationPatch::default()
                },
                12,
            )?;
            store.patch_traffic_annotations(
                &[3],
                &TrafficAnnotationPatch {
                    tags: Some(Vec::new()),
                    ..TrafficAnnotationPatch::default()
                },
                13,
            )?;
            // Clearing the only field of an annotation removes it.
            store.patch_traffic_annotations(&[2], &color(""), 12)?;
            // An unknown exchange fails the whole patch, leaving known rows untouched.
            assert!(matches!(
                store.patch_traffic_annotations(&[3, 999], &color("blue"), 13),
                Err(StoreError::TrafficNotFound(999))
            ));
        }
        let store = WorkspaceStore::open(&db)?;
        let all = query(&store, TrafficQueryFilter::default())?.rows;
        assert_eq!(
            row(&all, 1),
            Some((
                "red".to_string(),
                "IDOR candidate".to_string(),
                true,
                vec!["authz".to_string(), "idor".to_string()]
            ))
        );
        assert_eq!(
            row(&all, 2),
            Some((String::new(), String::new(), false, Vec::new()))
        );
        assert_eq!(
            row(&all, 3),
            Some((String::new(), String::new(), false, Vec::new()))
        );
        let stored = store.list_traffic_annotations()?;
        assert_eq!(stored.keys().copied().collect::<Vec<_>>(), vec![1]);
        drop(store);
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn search_supports_case_regex_and_negation() -> Result<(), StoreError> {
        let store = seeded()?;
        let search = |term: &str, regex: bool, case_sensitive: bool, negate: bool| {
            query(
                &store,
                TrafficQueryFilter {
                    search: Some(TrafficSearch {
                        term: term.to_string(),
                        regex,
                        case_sensitive,
                        negate,
                    }),
                    ..TrafficQueryFilter::default()
                },
            )
        };
        assert_eq!(
            ids(&search("secret-token", false, false, false)?),
            vec![5, 2]
        );
        assert_eq!(ids(&search("secret-token", false, true, false)?), vec![2]);
        assert_eq!(ids(&search(r"users\?id=\d+", true, false, false)?), vec![3]);
        // Literal mode must not treat the dot as a wildcard.
        assert_eq!(search("main.js", false, false, false)?.total, 1);
        assert_eq!(search("mainXjs", false, false, false)?.total, 0);
        assert_eq!(
            ids(&search("shop.test/api", false, false, false)?),
            vec![5, 3]
        );
        assert_eq!(ids(&search("token", false, false, true)?), vec![6, 4, 3, 1]);
        // Request headers are searched too.
        assert_eq!(search("X-Trace", false, false, false)?.total, 6);
        assert!(matches!(
            search("(unclosed", true, false, false),
            Err(StoreError::InvalidInput(_))
        ));
        Ok(())
    }

    #[test]
    fn url_predicate_filters_by_full_url_and_still_pages() -> Result<(), StoreError> {
        let store = seeded()?;
        let seen = std::cell::RefCell::new(Vec::new());
        let keep = |url: &str| {
            seen.borrow_mut().push(url.to_string());
            url.contains("://shop.test") && url.contains("/api/")
        };
        let result = store.query_traffic_where(
            &TrafficQueryFilter::default(),
            TrafficSort::default(),
            TrafficPage {
                offset: 0,
                limit: 1,
            },
            Some(&keep),
        )?;
        assert_eq!(result.total, 2);
        assert_eq!(result.rows.len(), 1);
        assert!(
            seen.borrow()
                .iter()
                .any(|u| u.ends_with("://shop.test/api/users?id=7")),
            "{:?}",
            seen.borrow()
        );
        Ok(())
    }

    #[test]
    fn filter_expressions_combine_with_search_and_read_indexed_text() -> Result<(), StoreError> {
        let store = seeded()?;
        let run = |expression: &str, search: Option<&str>| {
            query(
                &store,
                TrafficQueryFilter {
                    expression: Some(expression.to_string()),
                    search: search.map(|term| TrafficSearch {
                        term: term.to_string(),
                        ..TrafficSearch::default()
                    }),
                    ..TrafficQueryFilter::default()
                },
            )
        };
        assert_eq!(ids(&run(r#"host == "cdn.other""#, None)?), vec![4]);
        assert_eq!(ids(&run(r"path matches /users\?id=\d+/", None)?), vec![3]);
        assert_eq!(
            ids(&run(r#"not host contains "shop.test""#, None)?),
            vec![4]
        );
        assert_eq!(ids(&run("id < 5", Some("secret-token"))?), vec![2]);
        assert_eq!(run(r#"req.headers contains "x-trace""#, None)?.total, 6);
        assert_eq!(run(r#"resp.headers contains "x-trace""#, None)?.total, 0);
        assert!(matches!(
            run("stauts == 200", None),
            Err(StoreError::InvalidInput(e)) if e.contains("unknown field")
        ));
        Ok(())
    }

    #[test]
    fn sorts_and_pages() -> Result<(), StoreError> {
        let store = seeded()?;
        let sorted = |column: TrafficSortColumn, descending: bool| {
            store.query_traffic(
                &TrafficQueryFilter::default(),
                TrafficSort { column, descending },
                TrafficPage::default(),
            )
        };
        assert_eq!(
            ids(&sorted(TrafficSortColumn::Status, false)?),
            vec![6, 1, 2, 4, 3, 5]
        );
        assert_eq!(
            ids(&sorted(TrafficSortColumn::Duration, true)?),
            vec![5, 3, 1, 2, 6, 4]
        );
        assert_eq!(
            ids(&sorted(TrafficSortColumn::Host, false)?),
            vec![4, 1, 2, 3, 5, 6]
        );

        let page = |offset: u64, search: Option<&str>| {
            store.query_traffic(
                &TrafficQueryFilter {
                    search: search.map(|term| TrafficSearch {
                        term: term.to_string(),
                        ..TrafficSearch::default()
                    }),
                    ..TrafficQueryFilter::default()
                },
                TrafficSort {
                    column: TrafficSortColumn::Id,
                    descending: false,
                },
                TrafficPage { offset, limit: 2 },
            )
        };
        let second = page(2, None)?;
        assert_eq!((ids(&second), second.total), (vec![3, 4], 6));
        let last = page(4, None)?;
        assert_eq!(ids(&last), vec![5, 6]);
        let searched = page(1, Some("shop.test"))?;
        assert_eq!((ids(&searched), searched.total), (vec![2, 3], 5));
        Ok(())
    }

    #[test]
    fn migration_applies_on_0011_database_and_backfills() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name <= super::super::MIGRATION_0011_NAME)
        {
            apply_migration(&mut conn, name, sql)?;
        }
        conn.execute(
            "INSERT INTO traffic_exchanges
                (timestamp_ms, method, host, path, status_code, response_headers_json, scheme, tool)
             VALUES (1000, 'GET', 'legacy.test', '/index.HTML', 200, '{\"content-type\":\"text/html\"}', 'https', 'proxy')",
            [],
        )?;
        let id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO traffic_fts (traffic_id, method, host, path, req_headers, resp_headers, req_body_text, resp_body_text)
             VALUES (?1, 'GET', 'legacy.test', '/index.HTML', '{}', '{}', '', '<title>Old Page</title>')",
            params![id],
        )?;

        let store = WorkspaceStore::configure_and_migrate(conn)?;
        let result = query(&store, TrafficQueryFilter::default())?;
        let [row] = result.rows.as_slice() else {
            panic!("legacy row must survive migration 0012");
        };
        assert_eq!(row.record.host, "legacy.test");
        assert_eq!(row.mime_type, Some(MimeClass::Html));
        assert_eq!(row.page_title, "Old Page");
        assert_eq!(row.extension, "html");
        assert_eq!(row.response_length, Some(23));
        assert_eq!(row.duration_ms, None);
        Ok(())
    }
}

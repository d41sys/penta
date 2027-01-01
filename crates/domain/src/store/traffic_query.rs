//! HTTP History columns (length, MIME class, title, duration, extension) and the filtered,
//! sorted, paged traffic query behind the History and Logger grids.

use std::collections::HashMap;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};

use super::traffic_filter::{ExchangeView, FilterExpr};
use super::traffic_values::{CompiledRule, ValueRule};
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

/// Indexes for deleting exchanges: every column naming a blob, so a deletion finds which
/// bodies nothing references with one lookup per hash, and every column naming an exchange as
/// evidence, so it finds which exchanges must stay the same way.
pub(super) const MIGRATION_0025_NAME: &str = "0025_blob_and_evidence_reference_indexes";
pub(super) const MIGRATION_0025_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_traffic_request_blob ON traffic_exchanges(request_blob_hash);
CREATE INDEX IF NOT EXISTS idx_traffic_response_blob ON traffic_exchanges(response_blob_hash);
CREATE INDEX IF NOT EXISTS idx_poc_replays_blob ON poc_replays(evidence_blob_hash);
CREATE INDEX IF NOT EXISTS idx_ws_frames_blob ON websocket_frames(payload_blob_hash);
CREATE INDEX IF NOT EXISTS idx_finding_retests_blob ON finding_retests(evidence_blob_hash);
CREATE INDEX IF NOT EXISTS idx_organizer_items_request_blob ON organizer_items(request_blob_hash);
CREATE INDEX IF NOT EXISTS idx_organizer_items_response_blob ON organizer_items(response_blob_hash);
CREATE INDEX IF NOT EXISTS idx_finding_evidence_traffic ON finding_evidence(traffic_id);
CREATE INDEX IF NOT EXISTS idx_findings_traffic ON findings(traffic_id);
CREATE INDEX IF NOT EXISTS idx_task_goals_proof_traffic ON task_goals(proof_traffic_id);
"#;

/// The bodies deletions still have to remove: each hash waits until `due_ms` (0: now), so a
/// body kept because it was just written is removed once the grace has passed, and none is
/// forgotten when the app stops in between.
pub(super) const MIGRATION_0026_NAME: &str = "0026_blob_removal_queue";
pub(super) const MIGRATION_0026_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS blob_removal_retries (
    hash TEXT PRIMARY KEY,
    due_ms INTEGER NOT NULL
);
"#;

/// How each exchange was carried and changed (the Edited, IP and Listener port columns), the
/// request's parameter count, and responses of other text split from other binary ones.
/// Rows recorded before stay unknown (`remote_ip` empty, `listener_port` and `param_count`
/// NULL); `edited` was never recorded for them, so they read as unchanged.
pub(super) const MIGRATION_0021_NAME: &str = "0021_traffic_provenance_columns";
pub(super) const MIGRATION_0021_SQL: &str = r#"
ALTER TABLE traffic_exchanges ADD COLUMN edited INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_exchanges ADD COLUMN remote_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE traffic_exchanges ADD COLUMN listener_port INTEGER;
ALTER TABLE traffic_exchanges ADD COLUMN param_count INTEGER;
UPDATE traffic_exchanges SET mime_type = 'text'
WHERE mime_type = 'other' AND EXISTS (
    SELECT 1 FROM json_each(CASE WHEN json_valid(response_headers_json)
                                 THEN response_headers_json ELSE '[]' END) h
    WHERE h.type = 'array'
      AND lower(json_extract(h.value, '$[0]')) = 'content-type'
      AND (lower(json_extract(h.value, '$[1]')) LIKE 'text/%'
           OR lower(json_extract(h.value, '$[1]')) LIKE 'application/x-www-form-urlencoded%'
           OR lower(json_extract(h.value, '$[1]')) LIKE '%yaml%'
           OR lower(json_extract(h.value, '$[1]')) LIKE '%graphql%')
);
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
    t.http_version, t.state, t.state_reason, COALESCE(a.tags_json, '[]'),
    t.edited, t.remote_ip, t.listener_port, t.param_count, t.request_body_missing, t.account,
    t.device";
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
    /// Text of another kind: `text/*` besides the classes above, form bodies, YAML, GraphQL.
    Text,
    /// Anything else (fonts, archives, media, octet streams): "other binary".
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
            Self::Text => "text",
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
            "text" => Self::Text,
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
        } else if essence.starts_with("text/")
            || essence == "application/x-www-form-urlencoded"
            || essence.contains("yaml")
            || essence.contains("graphql")
        {
            Self::Text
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
    /// Only exchanges with an id at most this (Logger's paused view: what was stored then).
    pub up_to_id: Option<i64>,
    pub hide_without_response: bool,
    /// Hide exchanges answered 404 Not Found.
    pub hide_not_found: bool,
    pub only_with_params: bool,
    /// Status classes by hundreds digit: 1 = 1xx ... 5 = 5xx.
    pub status_classes: Vec<u8>,
    pub mime_classes: Vec<MimeClass>,
    /// Hide every MIME class (Open Suite's "Hide all"): nothing matches.
    pub hide_all_mime: bool,
    /// Extensions without the leading dot, case-insensitive.
    pub show_extensions: Vec<String>,
    pub hide_extensions: Vec<String>,
    pub search: Option<TrafficSearch>,
    pub tools: Vec<TrafficTool>,
    /// Keep only what these accounts' testing browsers sent.
    pub accounts: Vec<String>,
    /// Keep only what these paired devices sent.
    pub devices: Vec<String>,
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
    Edited,
    RemoteIp,
    ListenerPort,
    ParamCount,
    Account,
    Device,
    /// The response's `Set-Cookie` values, so by the cookies' names.
    Cookies,
    /// The query string of the path.
    Query,
    /// A column of the person's own, which [`WorkspaceStore::query_traffic_by_value`] sorts;
    /// anywhere else this is id order.
    Value,
}

impl TrafficSortColumn {
    const fn sql(self) -> &'static str {
        match self {
            Self::Id | Self::Value => "t.id",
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
            Self::Edited => "t.edited",
            Self::RemoteIp => "t.remote_ip",
            Self::ListenerPort => "COALESCE(t.listener_port, -1)",
            Self::ParamCount => "COALESCE(t.param_count, -1)",
            Self::Account => "t.account",
            Self::Device => "t.device",
            Self::Cookies => {
                "COALESCE((SELECT group_concat(json_extract(h.value, '$[1]'), ', ') \
                 FROM json_each(CASE WHEN json_valid(t.response_headers_json) \
                 THEN t.response_headers_json ELSE '[]' END) h \
                 WHERE lower(json_extract(h.value, '$[0]')) = 'set-cookie'), '')"
            }
            Self::Query => {
                "CASE WHEN instr(t.path, '?') > 0 THEN substr(t.path, instr(t.path, '?') + 1) \
                 ELSE '' END"
            }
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
    /// Match and replace or Intercept changed the request or the response.
    pub edited: bool,
    /// The address the exchange was sent to; empty when it was not recorded.
    pub remote_ip: String,
    /// The proxy listener port the client connected to; `None` when not through a listener.
    pub listener_port: Option<u16>,
    /// Parameters of the request (URL query, form body, cookies); `None` when not recorded.
    pub param_count: Option<u32>,
    /// The account whose testing browser sent it; empty for every other exchange.
    pub account: String,
    /// The paired device that sent it; empty for every other exchange.
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficQueryResult {
    pub rows: Vec<TrafficQueryRow>,
    /// Rows matching the filter, across all pages.
    pub total: u64,
    /// Rows the search or expression could not decide because a body could not be read whole.
    /// They are not in `rows`, whether the search is negated or not.
    pub unread: u64,
    /// Rows past [`MAX_SORTED_BY_VALUE`], which stand after the sorted ones in id order.
    pub unsorted: u64,
}

/// The most rows a sort by a column of the person's own covers: the newest that match.
pub const MAX_SORTED_BY_VALUE: usize = 50_000;

/// The workspace scope, for `in_scope` and for showing only what it allows.
#[derive(Clone, Copy)]
pub struct ScopeCheck<'a> {
    /// Whether the scope allows a full URL (`scheme://host:port/path?query`).
    pub contains: &'a dyn Fn(&str) -> bool,
    /// Keep only the rows it allows.
    pub only: bool,
}

impl std::fmt::Debug for ScopeCheck<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeCheck")
            .field("only", &self.only)
            .finish_non_exhaustive()
    }
}

/// What the site map shows of one exchange: no headers or bodies, so that all of History fits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteExchange {
    pub id: i64,
    pub timestamp_ms: i64,
    pub method: String,
    pub scheme: TrafficScheme,
    pub host: String,
    pub path: String,
    pub status_code: u16,
    pub tool: TrafficTool,
    pub mime_type: Option<MimeClass>,
}

impl WorkspaceStore {
    /// Every exchange as the site map needs it, newest first.
    pub fn list_site_exchanges(&self) -> Result<Vec<SiteExchange>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, method, scheme, host, path, status_code, tool, mime_type
             FROM traffic_exchanges ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SiteExchange {
                id: row.get(0)?,
                timestamp_ms: row.get(1)?,
                method: row.get(2)?,
                scheme: row.get(3)?,
                host: row.get(4)?,
                path: row.get(5)?,
                status_code: row.get(6)?,
                tool: row.get(7)?,
                mime_type: row
                    .get::<_, Option<String>>(8)?
                    .and_then(|m| MimeClass::from_db_str(&m)),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The accounts History holds exchanges of, in name order.
    pub fn list_traffic_accounts(&self) -> Result<Vec<String>, StoreError> {
        self.named_in_traffic(
            "SELECT DISTINCT account FROM traffic_exchanges WHERE account <> '' ORDER BY account",
        )
    }

    /// The paired devices History holds exchanges of, in name order.
    pub fn list_traffic_devices(&self) -> Result<Vec<String>, StoreError> {
        self.named_in_traffic(
            "SELECT DISTINCT device FROM traffic_exchanges WHERE device <> '' ORDER BY device",
        )
    }

    fn named_in_traffic(&self, sql: &str) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<Result<Vec<String>, _>>()?)
    }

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

    /// [`Self::query_traffic`] with the workspace scope known.
    ///
    /// # Errors
    /// `StoreError::InvalidInput` for a search regex that does not compile.
    pub fn query_traffic_where(
        &self,
        filter: &TrafficQueryFilter,
        sort: TrafficSort,
        page: TrafficPage,
        scope: Option<ScopeCheck<'_>>,
    ) -> Result<TrafficQueryResult, StoreError> {
        let page = (page.offset, clamp_query_limit(page.limit));
        match self.traffic_where(filter, sort, Some(page), scope)? {
            Matched::Page(found) => Ok(found),
            Matched::All { unread, .. } => Ok(TrafficQueryResult {
                rows: Vec::new(),
                total: 0,
                unread,
                unsorted: 0,
            }),
        }
    }

    /// The ids of every exchange [`Self::query_traffic_where`] matches, in its order, read in
    /// one query so that capture going on meanwhile neither repeats nor skips one. The second
    /// value counts those it could not judge.
    pub fn matching_traffic_ids(
        &self,
        filter: &TrafficQueryFilter,
        sort: TrafficSort,
        scope: Option<ScopeCheck<'_>>,
    ) -> Result<(Vec<i64>, u64), StoreError> {
        match self.traffic_where(filter, sort, None, scope)? {
            Matched::All { ids, unread } => Ok((ids, unread)),
            // Asked for no page, so none is returned.
            Matched::Page(found) => Ok((
                found.rows.iter().map(|r| r.record.id).collect(),
                found.unread,
            )),
        }
    }

    /// [`Self::query_traffic_where`] ordered by the first value `rule` finds in each exchange:
    /// numbers as numbers and before words, and the rows without one last either way.
    ///
    /// # Errors
    /// `StoreError::InvalidInput` for a rule or a filter that does not read.
    pub fn query_traffic_by_value(
        &self,
        filter: &TrafficQueryFilter,
        rule: &ValueRule,
        descending: bool,
        page: TrafficPage,
        scope: Option<ScopeCheck<'_>>,
    ) -> Result<TrafficQueryResult, StoreError> {
        let rule = CompiledRule::new(rule.clone()).map_err(StoreError::InvalidInput)?;
        let (mut ids, unread) = self.matching_traffic_ids(filter, TrafficSort::default(), scope)?;
        let total = ids.len();
        let rest = ids.split_off(total.min(MAX_SORTED_BY_VALUE));
        let unsorted = rest.len();
        let values = self.first_values(&ids, &rule)?;
        let keys: HashMap<i64, (Option<f64>, String)> = values
            .into_iter()
            .map(|(id, v)| {
                let number = v.trim().parse::<f64>().ok().filter(|n| n.is_finite());
                (id, (number, v.to_lowercase()))
            })
            .collect();
        // Stable, so equal values stay newest first.
        ids.sort_by(|a, b| match (keys.get(a), keys.get(b)) {
            (Some(a), Some(b)) => {
                let order = match (a.0, b.0) {
                    (Some(a), Some(b)) => a.total_cmp(&b),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => a.1.cmp(&b.1),
                };
                if descending { order.reverse() } else { order }
            }
            (a, b) => b.is_some().cmp(&a.is_some()),
        });
        ids.extend(rest);
        let rows = self.rows_in_order(&ids, page.offset, clamp_query_limit(page.limit))?;
        Ok(TrafficQueryResult {
            rows,
            total: u64::try_from(total).unwrap_or(u64::MAX),
            unread,
            unsorted: u64::try_from(unsorted).unwrap_or(u64::MAX),
        })
    }

    /// The page of `ids` at `offset`, as rows in that order.
    fn rows_in_order(
        &self,
        ids: &[i64],
        offset: u64,
        limit: i64,
    ) -> Result<Vec<TrafficQueryRow>, StoreError> {
        let page_ids: Vec<i64> = ids
            .iter()
            .copied()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .take(usize::try_from(limit).unwrap_or(MAX_QUERY_LIMIT))
            .collect();
        let mut by_id = HashMap::with_capacity(page_ids.len());
        if !page_ids.is_empty() {
            let conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let placeholders = vec!["?"; page_ids.len()].join(", ");
            let mut stmt = conn.prepare(&format!(
                "SELECT {QUERY_COLUMNS} {QUERY_FROM} WHERE t.id IN ({placeholders})"
            ))?;
            for row in stmt.query_map(rusqlite::params_from_iter(page_ids.iter()), map_query_row)? {
                let row = row?;
                by_id.insert(row.record.id, row);
            }
        }
        Ok(page_ids.iter().filter_map(|id| by_id.remove(id)).collect())
    }

    fn traffic_where(
        &self,
        filter: &TrafficQueryFilter,
        sort: TrafficSort,
        page: Option<(u64, i64)>,
        scope: Option<ScopeCheck<'_>>,
    ) -> Result<Matched, StoreError> {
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
        if expression.as_ref().is_some_and(FilterExpr::uses_scope) && scope.is_none() {
            return Err(StoreError::InvalidInput(
                "filter: in_scope needs the workspace scope, which is not known here".to_string(),
            ));
        }
        let keep_url = scope.filter(|s| s.only).map(|s| s.contains);
        let in_scope = scope
            .filter(|_| expression.as_ref().is_some_and(FilterExpr::uses_scope))
            .map(|s| s.contains);
        let (where_sql, args) = filter_sql(filter);
        let direction = if sort.descending { "DESC" } else { "ASC" };
        let order_sql = format!("{} {direction}, t.id {direction}", sort.column.sql());
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if search.is_none() && expression.is_none() && keep_url.is_none() {
            let Some((offset, limit)) = page else {
                let ids = conn
                    .prepare(&format!(
                        "SELECT t.id {QUERY_FROM} {where_sql} ORDER BY {order_sql}"
                    ))?
                    .query_map(rusqlite::params_from_iter(args.iter()), |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                return Ok(Matched::All { ids, unread: 0 });
            };
            let total: i64 = conn.query_row(
                &format!("SELECT COUNT(*) {QUERY_FROM} {where_sql}"),
                rusqlite::params_from_iter(args.iter()),
                |row| row.get(0),
            )?;
            let paging = [
                Value::Integer(limit),
                Value::Integer(i64::try_from(offset).unwrap_or(i64::MAX)),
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
            return Ok(Matched::Page(TrafficQueryResult {
                rows,
                total: u64::try_from(total).unwrap_or(0),
                unread: 0,
                unsorted: 0,
            }));
        }

        let ordered = {
            let mut stmt = conn.prepare(&format!(
                "SELECT t.id, t.method, t.host, t.path, t.scheme, t.status_code, t.response_length,
                    t.mime_type, t.page_title, t.extension, t.tool, t.duration_ms, {HAS_PARAMS_SQL},
                    COALESCE(a.color, ''), COALESCE(a.note, ''), COALESCE(a.bookmarked, 0),
                    COALESCE(a.tags_json, ''), t.request_blob_hash, t.response_blob_hash,
                    t.request_body_missing,
                    instr(t.state_reason, '{CUT_BODY_REASON}') > 0
                        OR instr(t.state_reason, '{CAPTURE_CUT_REASON}') > 0,
                    t.account, t.state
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
                    req_blob: row.get(17)?,
                    resp_blob: row.get(18)?,
                    request_body_missing: row.get::<_, i64>(19)? != 0,
                    response_cut: row.get::<_, i64>(20)? != 0,
                    account: row.get(21)?,
                    state: row.get(22)?,
                    in_scope: false,
                })
            })?
            .collect::<Result<Vec<RowFields>, _>>()?
        };
        let needs_text =
            search.is_some() || expression.as_ref().is_some_and(FilterExpr::needs_text);
        // Where each row's indexed texts are.
        let mut indexed: HashMap<i64, i64> = HashMap::new();
        if needs_text {
            let mut stmt = conn.prepare("SELECT traffic_id, rowid FROM traffic_fts")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                indexed.insert(row.get(0)?, row.get(1)?);
            }
        }
        // Judging takes as long as the rows and the disk do: recording goes on meanwhile.
        drop(conn);
        let mut ordered: Vec<RowFields> = ordered
            .into_iter()
            .filter(|r| keep_url.is_none_or(|keep| keep(&row_url(r))))
            .collect();
        if let Some(contains) = in_scope {
            for r in &mut ordered {
                r.in_scope = contains(&row_url(r));
            }
        }
        let judge = Judge {
            search: search.as_ref(),
            expression: expression.as_ref(),
        };
        let from_store = needs_text || expression.as_ref().is_some_and(FilterExpr::needs_headers);
        // Whether each row is kept; a row without an entry could not be decided.
        let mut verdicts: HashMap<i64, bool> = HashMap::with_capacity(ordered.len());
        // What an exchange says does not change between pages or captures, so each row is
        // judged once per query. The row's own columns say when an answer is out of date.
        let asked = hash_of(&format!("{:?}{:?}", filter.search, filter.expression));
        let cache = || {
            self.body_verdicts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        for fields in &ordered {
            let verdict = if from_store {
                let key = (asked, fields.id);
                let columns = hash_of(fields);
                let known = cache()
                    .get(&key)
                    .filter(|(seen, _)| *seen == columns)
                    .map(|(_, verdict)| *verdict);
                match known {
                    Some(verdict) => verdict,
                    None => {
                        let rowid = indexed.get(&fields.id).copied();
                        let verdict = self.judge_stored(&judge, fields, rowid, needs_text)?;
                        // A pending row is still being written.
                        if fields.state != "pending" {
                            let mut cache = cache();
                            make_room(&mut cache);
                            cache.insert(key, (columns, verdict));
                        }
                        verdict
                    }
                }
            } else {
                judge.verdict(fields, None, &Texts::default())
            };
            if let Some(keep) = verdict {
                verdicts.insert(fields.id, keep);
            }
        }
        let unread = ordered.len().saturating_sub(verdicts.len());
        let kept: Vec<i64> = ordered
            .iter()
            .filter(|r| verdicts.get(&r.id) == Some(&true))
            .map(|r| r.id)
            .collect();
        let unread = u64::try_from(unread).unwrap_or(u64::MAX);
        let Some((offset, limit)) = page else {
            return Ok(Matched::All { ids: kept, unread });
        };
        Ok(Matched::Page(TrafficQueryResult {
            rows: self.rows_in_order(&kept, offset, limit)?,
            total: u64::try_from(kept.len()).unwrap_or(u64::MAX),
            unread,
            unsorted: 0,
        }))
    }
}

/// What a query found: one page of rows, or the ids of everything it matches.
enum Matched {
    Page(TrafficQueryResult),
    All { ids: Vec<i64>, unread: u64 },
}

/// How a row's reason starts when the server cut the response body off: what History holds
/// of that body is never all of it.
pub const CUT_BODY_REASON: &str = "upstream response body failed";

/// How a row's reason starts when History kept only the start of the response body.
pub const CAPTURE_CUT_REASON: &str = "response body cut in History";

/// Body verdicts, or first values, kept before a quarter of them go.
const MAX_CACHED: usize = 200_000;

/// A full cache loses a quarter; emptying it would reread every body at once.
pub(super) fn make_room<K, V>(cache: &mut HashMap<K, V>) {
    if cache.len() >= MAX_CACHED {
        let mut nth = 0_u8;
        cache.retain(|_, _| {
            nth = (nth + 1) % 4;
            nth != 0
        });
    }
}

pub(super) fn hash_of<T: std::hash::Hash + ?Sized>(value: &T) -> u64 {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    BuildHasherDefault::<DefaultHasher>::default().hash_one(value)
}

/// Whether the headers name a body of pixels, glyphs or sound, which holds no text to search.
fn is_media(headers_json: &str) -> bool {
    let content_type = crate::HeaderList::from_json(headers_json)
        .ok()
        .and_then(|h| h.get("content-type").map(str::to_ascii_lowercase));
    content_type.is_some_and(|t| {
        let t = t.trim_start();
        t.starts_with("image/") && !t.starts_with("image/svg")
            || ["font/", "audio/", "video/"]
                .iter()
                .any(|kind| t.starts_with(kind))
    })
}

/// The shortest text `truncate_fts_body` leaves of a longer body (it backs off to a
/// character boundary), so a body text this long may be only the start.
const INDEXED_TEXT_CUT: usize = 65_533;

/// The text of one exchange a query reads, and whether each body is only its start.
#[derive(Default)]
struct Texts<'a> {
    req_headers: &'a str,
    resp_headers: &'a str,
    req_body: &'a str,
    resp_body: &'a str,
    /// The headers as stored, empty unless the expression reads one.
    stored_headers: [&'a str; 2],
    req_partial: bool,
    resp_partial: bool,
}

impl<'a> Texts<'a> {
    /// The indexed request and response headers and bodies, and the headers as stored.
    fn of(indexed: [&'a str; 4], headers: &'a [String; 2], r: &RowFields) -> Self {
        let [req_headers, resp_headers, req_body, resp_body] = indexed;
        // A media body the index took no text from is left out of the search, not unread.
        let media = |body: &str, headers: &str| body.is_empty() && is_media(headers);
        Self {
            req_headers,
            resp_headers,
            req_body,
            resp_body,
            stored_headers: [&headers[0], &headers[1]],
            req_partial: r.req_body_partial(req_body) && !media(req_body, req_headers),
            resp_partial: r.response_cut
                || r.resp_body_partial(resp_body) && !media(resp_body, resp_headers),
        }
    }
}

/// The search and the filter expression of one query.
struct Judge<'a> {
    search: Option<&'a (regex::bytes::Regex, bool)>,
    expression: Option<&'a FilterExpr>,
}

impl Judge<'_> {
    /// Whether the row is kept, `search_hit` being what the texts gave; `None` when a partial
    /// body leaves it open.
    fn verdict(&self, r: &RowFields, search_hit: Option<bool>, texts: &Texts<'_>) -> Option<bool> {
        let searched = match (self.search, search_hit) {
            (Some((_, negate)), Some(true)) => Some(!negate),
            (Some((_, negate)), _) if !(texts.req_partial || texts.resp_partial) => Some(*negate),
            (Some(_), _) => None,
            (None, _) => Some(true),
        };
        let filtered = self.expression.map_or(Some(true), |expr| {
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
                req_headers: texts.req_headers,
                resp_headers: texts.resp_headers,
                req_body: texts.req_body,
                resp_body: texts.resp_body,
                account: &r.account,
                in_scope: r.in_scope,
                req_headers_json: texts.stored_headers[0],
                resp_headers_json: texts.stored_headers[1],
                req_partial: texts.req_partial,
                resp_partial: texts.resp_partial,
            })
        });
        match (searched, filtered) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        }
    }
}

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
#[derive(Hash)]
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
    req_blob: Option<String>,
    resp_blob: Option<String>,
    request_body_missing: bool,
    /// History holds only the start of the response body.
    response_cut: bool,
    account: String,
    state: String,
    /// Set only when the expression asks.
    in_scope: bool,
}

impl RowFields {
    /// Whether `indexed` may be less than the request body.
    fn req_body_partial(&self, indexed: &str) -> bool {
        indexed.len() >= INDEXED_TEXT_CUT
            || indexed.is_empty() && (self.req_blob.is_some() || self.request_body_missing)
    }

    /// Whether `indexed` may be less than the response body. A response that says it has a
    /// length and has no stored body was not kept; `HEAD` and `304` name one they do not send.
    fn resp_body_partial(&self, indexed: &str) -> bool {
        indexed.len() >= INDEXED_TEXT_CUT
            || indexed.is_empty()
                && (self.resp_blob.is_some()
                    || self.length.is_some_and(|n| n > 0)
                        && self.status != 304
                        && !self.method.eq_ignore_ascii_case("HEAD"))
    }
}

impl WorkspaceStore {
    /// [`Judge::verdict`] over what is stored of one row: its headers and indexed texts, and,
    /// where those leave it open, each partial body read whole. The database is held only
    /// while the row is copied. A body that cannot be read leaves the indexed start.
    fn judge_stored(
        &self,
        judge: &Judge<'_>,
        r: &RowFields,
        rowid: Option<i64>,
        needs_text: bool,
    ) -> Result<Option<bool>, StoreError> {
        let needs_headers = judge.expression.is_some_and(FilterExpr::needs_headers);
        let mut headers = [String::new(), String::new()];
        // The indexed method, host, path, headers and bodies, in that order.
        let mut row_texts: [String; 7] = Default::default();
        {
            let conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if needs_headers {
                let found = conn
                    .prepare_cached(
                        "SELECT request_headers_json, response_headers_json
                         FROM traffic_exchanges WHERE id = ?1",
                    )?
                    .query_row([r.id], |row| Ok([row.get(0)?, row.get(1)?]))
                    .optional()?;
                let Some(found) = found else {
                    return Ok(None);
                };
                headers = found;
            }
            if needs_text {
                let Some(rowid) = rowid else {
                    return Ok(None);
                };
                let texts_of = |row: &rusqlite::Row<'_>| {
                    let mut texts: [String; 7] = Default::default();
                    for (at, text) in texts.iter_mut().enumerate() {
                        if let rusqlite::types::ValueRef::Text(bytes) = row.get_ref(at)? {
                            *text = String::from_utf8_lossy(bytes).into_owned();
                        }
                    }
                    Ok(texts)
                };
                const TEXTS: &str = "SELECT method, host, path, req_headers, resp_headers,
                    req_body_text, resp_body_text FROM traffic_fts";
                let mut found = conn
                    .prepare_cached(&format!("{TEXTS} WHERE rowid = ?1 AND traffic_id = ?2"))?
                    .query_row([rowid, r.id], texts_of)
                    .optional()?;
                // A row written again since its rowid was read has its texts under another:
                // only then is the index, which has none on the exchange, looked through.
                if found.is_none() {
                    found = conn
                        .prepare_cached(&format!("{TEXTS} WHERE traffic_id = ?1"))?
                        .query_row([r.id], texts_of)
                        .optional()?;
                }
                let Some(found) = found else {
                    return Ok(None);
                };
                row_texts = found;
            }
        }
        let [
            _,
            host,
            path,
            req_headers,
            resp_headers,
            req_indexed,
            resp_indexed,
        ] = &row_texts;
        let indexed_hit = judge.search.map(|(pattern, _)| {
            row_texts
                .iter()
                .any(|text| pattern.is_match(text.as_bytes()))
                || pattern.is_match(format!("{host}{path}").as_bytes())
        });
        let texts = if needs_text {
            Texts::of(
                [req_headers, resp_headers, req_indexed, resp_indexed],
                &headers,
                r,
            )
        } else {
            Texts {
                stored_headers: [&headers[0], &headers[1]],
                ..Texts::default()
            }
        };
        if let Some(verdict) = judge.verdict(r, indexed_hit, &texts) {
            return Ok(Some(verdict));
        }
        if !needs_text {
            return Ok(None);
        }
        let read = |hash: &Option<String>, headers: &str| -> Option<Vec<u8>> {
            let encoding = crate::HeaderList::from_json(headers)
                .ok()
                .and_then(|h| h.get_joined("content-encoding"));
            (self.body_reader.as_ref()?)(hash.as_deref()?, encoding.as_deref())
        };
        let req_whole = texts.req_partial.then(|| read(&r.req_blob, req_headers));
        let resp_whole = texts.resp_partial.then(|| read(&r.resp_blob, resp_headers));
        let search_hit = judge.search.map(|(pattern, _)| {
            indexed_hit == Some(true)
                || [&req_whole, &resp_whole]
                    .into_iter()
                    .any(|body| matches!(body, Some(Some(bytes)) if pattern.is_match(bytes)))
        });
        // The expression reads text; only it pays for the conversion.
        let text = |whole: &Option<Option<Vec<u8>>>, indexed: &str| match whole {
            Some(Some(bytes)) if judge.expression.is_some() => {
                String::from_utf8_lossy(bytes).into_owned()
            }
            _ => indexed.to_string(),
        };
        let (req_body, resp_body) = (
            text(&req_whole, req_indexed),
            text(&resp_whole, resp_indexed),
        );
        let whole = Texts {
            req_headers,
            resp_headers,
            stored_headers: texts.stored_headers,
            req_partial: matches!(req_whole, Some(None)),
            resp_partial: r.response_cut || matches!(resp_whole, Some(None)),
            req_body: &req_body,
            resp_body: &resp_body,
        };
        Ok(judge.verdict(r, search_hit, &whole))
    }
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
        edited: row.get::<_, i64>(25)? != 0,
        remote_ip: row.get(26)?,
        listener_port: row
            .get::<_, Option<i64>>(27)?
            .and_then(|p| u16::try_from(p).ok()),
        param_count: row
            .get::<_, Option<i64>>(28)?
            .and_then(|n| u32::try_from(n).ok()),
        account: row.get(30)?,
        device: row.get(31)?,
    })
}

/// Parameters of a request as History counts them: URL query pairs, pairs of a form-encoded
/// body, and cookies in its `Cookie` headers.
pub(super) fn param_count(path: &str, request_headers_json: &str, body_text: &str) -> i64 {
    let pairs = |s: &str| s.split('&').filter(|p| !p.trim().is_empty()).count();
    let query = path
        .split('#')
        .next()
        .and_then(|p| p.split_once('?'))
        .map_or(0, |(_, q)| pairs(q));
    let headers = crate::HeaderList::from_json(request_headers_json).unwrap_or_default();
    let form = headers.get("content-type").is_some_and(|ct| {
        ct.trim()
            .to_ascii_lowercase()
            .starts_with("application/x-www-form-urlencoded")
    });
    let body = if form { pairs(body_text.trim()) } else { 0 };
    let cookies: usize = headers
        .get_all("cookie")
        .map(|v| v.split(';').filter(|c| c.contains('=')).count())
        .sum();
    i64::try_from(query + body + cookies).unwrap_or(i64::MAX)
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
    if !filter.accounts.is_empty() {
        push_in("t.account", false, texts(&filter.accounts));
    }
    if !filter.devices.is_empty() {
        push_in("t.device", false, texts(&filter.devices));
    }
    if !filter.colors.is_empty() {
        push_in("a.color", false, texts(&filter.colors));
    }
    if filter.hide_without_response {
        clauses.push("t.status_code > 0".to_string());
    }
    if filter.hide_not_found {
        clauses.push("t.status_code <> 404".to_string());
    }
    if filter.hide_all_mime {
        clauses.push("0".to_string());
    }
    if filter.only_with_params {
        clauses.push(HAS_PARAMS_SQL.to_string());
    }
    // One value however many ids: a long choice would pass SQLite's limit on placeholders.
    if let Some(ids) = &filter.ids {
        let ids: Vec<String> = ids.iter().map(i64::to_string).collect();
        clauses.push("t.id IN (SELECT value FROM json_each(?))".to_string());
        args.push(Value::Text(format!("[{}]", ids.join(","))));
    }
    if filter.has_note {
        clauses.push("COALESCE(a.note, '') <> ''".to_string());
    }
    if let Some(after_id) = filter.after_id {
        clauses.push("t.id > ?".to_string());
        args.push(Value::Integer(after_id));
    }
    if let Some(up_to_id) = filter.up_to_id {
        clauses.push("t.id <= ?".to_string());
        args.push(Value::Integer(up_to_id));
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
                request_body_missing: false,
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

    #[test]
    fn an_exchange_keeps_the_account_it_was_recorded_as_and_an_old_workspace_opens()
    -> Result<(), StoreError> {
        let seed = |path| Seed {
            host: "app.test",
            path,
            status: 200,
            tool: TrafficTool::Proxy,
            content_type: "text/plain",
            body: "",
            duration_ms: None,
            ts: 1,
        };
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("workspace.sqlite");
        {
            // A workspace from before accounts were recorded, with an exchange in it.
            let mut conn = Connection::open(&file)?;
            conn.execute_batch(MIGRATION_LEDGER_SQL)?;
            for &(name, sql) in MIGRATIONS
                .iter()
                .take_while(|(name, _)| *name != "0041_traffic_account")
            {
                apply_migration(&mut conn, name, sql)?;
            }
            conn.execute(
                "INSERT INTO traffic_exchanges (timestamp_ms, method, host, path, status_code)
                 VALUES (1, 'GET', 'old.test', '/old', 200)",
                [],
            )?;
        }
        {
            let store = WorkspaceStore::open(&file)?;
            record(&store, &seed("/mine"))?;
            record(&store.recording_as("alice"), &seed("/alice"))?;
            record(&store.recording_as("Alice"), &seed("/other"))?;
        }
        let store = WorkspaceStore::open(&file)?;
        assert_eq!(store.list_traffic_accounts()?, ["Alice", "alice"]);
        let page = TrafficPage {
            offset: 0,
            limit: 10,
        };
        let paths = |accounts: &[&str]| -> Result<Vec<(String, String)>, StoreError> {
            let filter = TrafficQueryFilter {
                accounts: accounts.iter().map(|a| (*a).to_string()).collect(),
                ..TrafficQueryFilter::default()
            };
            let sort = TrafficSort {
                column: TrafficSortColumn::Account,
                descending: false,
            };
            Ok(store
                .query_traffic(&filter, sort, page)?
                .rows
                .into_iter()
                .map(|row| (row.record.path, row.account))
                .collect())
        };
        let pair = |path: &str, account: &str| (path.to_string(), account.to_string());
        assert_eq!(paths(&["alice"])?, [pair("/alice", "alice")]);
        assert_eq!(
            paths(&["alice", "Alice"])?,
            [pair("/other", "Alice"), pair("/alice", "alice")]
        );
        let all = paths(&[])?;
        assert_eq!(all.len(), 4);
        assert!(all.contains(&pair("/old", "")) && all.contains(&pair("/mine", "")));
        Ok(())
    }

    #[test]
    fn an_exchange_keeps_the_device_it_came_from_and_is_not_an_account() -> Result<(), StoreError> {
        let seed = |path| Seed {
            host: "app.test",
            path,
            status: 200,
            tool: TrafficTool::Proxy,
            content_type: "text/plain",
            body: "",
            duration_ms: None,
            ts: 1,
        };
        let store = WorkspaceStore::open_in_memory()?;
        record(&store, &seed("/mine"))?;
        record(&store.recording_from_device("My phone"), &seed("/phone"))?;
        assert_eq!(store.list_traffic_devices()?, ["My phone"]);
        assert!(store.list_traffic_accounts()?.is_empty());
        let filter = TrafficQueryFilter {
            devices: vec!["My phone".to_string()],
            ..TrafficQueryFilter::default()
        };
        let sort = TrafficSort {
            column: TrafficSortColumn::Device,
            descending: false,
        };
        let page = TrafficPage {
            offset: 0,
            limit: 10,
        };
        let rows = store.query_traffic(&filter, sort, page)?.rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (
                rows[0].record.path.as_str(),
                rows[0].device.as_str(),
                rows[0].account.as_str()
            ),
            ("/phone", "My phone", "")
        );
        Ok(())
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
    fn up_to_id_keeps_older_rows_with_the_other_filters_and_an_expression() -> Result<(), StoreError>
    {
        let store = seeded()?;
        let frozen = query(
            &store,
            TrafficQueryFilter {
                up_to_id: Some(4),
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&frozen), vec![4, 3, 2, 1]);
        assert_eq!(frozen.total, 4);
        let filtered = query(
            &store,
            TrafficQueryFilter {
                up_to_id: Some(4),
                expression: Some("id >= 2".to_string()),
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&filtered), vec![4, 3, 2]);
        assert_eq!(filtered.total, 3);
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
            Some(ScopeCheck {
                contains: &keep,
                only: true,
            }),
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

        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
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

    /// A blob store of the test's own under the temp folder.
    fn temp_blobs(label: &str) -> Result<(crate::blobs::BlobStore, std::path::PathBuf), TestError> {
        let dir = std::env::temp_dir().join(format!(
            "penta-delete-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Ok((crate::blobs::BlobStore::open(&dir)?, dir))
    }

    type TestError = Box<dyn std::error::Error>;

    /// Date blob `hash` an hour back, as a body captured long before the deletion.
    fn age(dir: &std::path::Path, hash: &str) -> std::io::Result<()> {
        let path = dir.join(&hash[..2]).join(hash);
        std::fs::File::options()
            .write(true)
            .open(path)?
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
    }

    /// Store `body` as a blob captured an hour ago.
    fn put_aged(
        blobs: &crate::blobs::BlobStore,
        dir: &std::path::Path,
        body: &[u8],
    ) -> Result<String, TestError> {
        let hash = blobs.put(body, &crate::blobs::pin())?;
        age(dir, &hash)?;
        Ok(hash)
    }

    #[test]
    fn delete_traffic_removes_rows_annotations_search_and_unshared_blobs() -> Result<(), TestError>
    {
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("unshared")?;
        let (req_a, req_b, shared) = (
            put_aged(&blobs, &dir, b"req-a")?,
            put_aged(&blobs, &dir, b"req-b")?,
            put_aged(&blobs, &dir, b"shared")?,
        );
        let with_blobs = |path: &str, req: &str, resp: &str| {
            store.record_traffic_with_fts(
                &TrafficRecord {
                    timestamp_ms: 2_000,
                    method: "POST".to_string(),
                    host: "blob.test".to_string(),
                    path: path.to_string(),
                    status_code: 200,
                    request_blob_hash: Some(req.to_string()),
                    response_blob_hash: Some(resp.to_string()),
                    request_headers_json: "[]".to_string(),
                    response_headers_json: "[]".to_string(),
                    ..TrafficRecord::default()
                },
                "needle-body",
                "",
            )
        };
        let a = with_blobs("/a", &req_a, &shared)?;
        let b = with_blobs("/b", &req_b, &shared)?;
        store.patch_traffic_annotations(
            &[a, 1],
            &TrafficAnnotationPatch {
                note: Some("look".to_string()),
                ..TrafficAnnotationPatch::default()
            },
            5,
        )?;

        let gone = store.delete_traffic(&[a, 1, 999], &blobs)?;
        assert_eq!(gone.deleted, 2);
        // `shared` is still held by exchange b; req-a is no longer referenced.
        assert_eq!(gone.orphaned, vec![req_a.clone()]);
        assert!(gone.blob_failures.is_empty() && gone.kept.is_empty());
        assert!(blobs.get(&req_a).is_err());
        assert!(blobs.get(&shared).is_ok());
        assert!(store.get_traffic_by_id(a)?.is_none());
        assert!(store.get_traffic_by_id(1)?.is_none());
        assert!(store.list_traffic_annotations()?.is_empty());
        let found = query(
            &store,
            TrafficQueryFilter {
                search: Some(TrafficSearch {
                    term: "needle-body".to_string(),
                    ..TrafficSearch::default()
                }),
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&found), vec![b]);

        let last = store.delete_traffic(&[b], &blobs)?;
        let mut both = vec![req_b.clone(), shared.clone()];
        both.sort();
        assert_eq!(last.orphaned, both);
        assert!(blobs.get(&req_b).is_err() && blobs.get(&shared).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn delete_traffic_reports_a_blob_it_cannot_remove_and_still_deletes_the_rows()
    -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("stuck")?;
        let body = put_aged(&blobs, &dir, b"stuck body")?;
        let id = store.record_traffic(&TrafficRecord {
            method: "GET".to_string(),
            host: "stuck.test".to_string(),
            path: "/".to_string(),
            response_blob_hash: Some(body.clone()),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..TrafficRecord::default()
        })?;
        let shard = dir.join(&body[..2]);
        std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o555))?;
        let gone = store.delete_traffic(&[id], &blobs);
        std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o755))?;
        let gone = gone?;
        assert_eq!(gone.deleted, 1);
        assert!(store.get_traffic_by_id(id)?.is_none());
        assert_eq!(gone.blob_failures.len(), 1);
        assert!(gone.blob_failures[0].starts_with(&body));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn delete_traffic_keeps_exchanges_findings_and_goals_name_and_their_blobs()
    -> Result<(), TestError> {
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("kept")?;
        let body = put_aged(&blobs, &dir, b"proof body")?;
        let record = |path: &str| {
            store.record_traffic(&TrafficRecord {
                method: "GET".to_string(),
                host: "proof.test".to_string(),
                path: path.to_string(),
                status_code: 200,
                response_blob_hash: Some(body.clone()),
                request_headers_json: "[]".to_string(),
                response_headers_json: "[]".to_string(),
                ..TrafficRecord::default()
            })
        };
        let (evidence, named, proof, free) =
            (record("/e")?, record("/f")?, record("/g")?, record("/x")?);
        {
            let conn = store.conn.lock().map_err(|_| "store lock poisoned")?;
            conn.execute(
                "INSERT INTO finding_evidence (finding_id, traffic_id, created_at_ms) VALUES ('f1', ?1, 1)",
                params![evidence],
            )?;
            conn.execute(
                "INSERT INTO findings (id, title, severity, vuln_class, status, traffic_id, summary, created_at_ms)
                 VALUES ('f2', 't', 'low', 'xss', 'open', ?1, '', 1)",
                params![named],
            )?;
            conn.execute(
                "INSERT INTO task_goals (id, title, proof_traffic_id, updated_at_ms) VALUES ('g1', 't', ?1, 1)",
                params![proof],
            )?;
        }
        let gone = store.delete_traffic(&[evidence, named, proof, free], &blobs)?;
        assert_eq!(gone.deleted, 1);
        assert_eq!(
            gone.kept
                .iter()
                .map(|k| (k.id, k.reason))
                .collect::<Vec<_>>(),
            vec![
                (evidence, crate::store::KeptReason::FindingEvidence),
                (named, crate::store::KeptReason::FindingEvidence),
                (proof, crate::store::KeptReason::GoalProof),
            ]
        );
        assert_eq!(
            gone.kept_summary().as_deref(),
            Some("2 kept: evidence for a finding; 1 kept: proof for a goal")
        );
        for id in [evidence, named, proof] {
            assert!(store.get_traffic_by_id(id)?.is_some());
        }
        assert!(store.get_traffic_by_id(free)?.is_none());
        // The kept exchanges still hold the body.
        assert!(gone.orphaned.is_empty());
        assert_eq!(blobs.get(&body)?, b"proof body");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn a_body_put_seconds_before_a_deletion_survives_for_the_row_stored_after_it()
    -> Result<(), TestError> {
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("grace")?;
        let body = blobs.put(b"late row body", &crate::blobs::pin())?;
        let old = |id: i64| store.get_traffic_by_id(id);
        let row = |path: &str| {
            store.record_traffic(&TrafficRecord {
                method: "GET".to_string(),
                host: "grace.test".to_string(),
                path: path.to_string(),
                response_blob_hash: Some(body.clone()),
                request_headers_json: "[]".to_string(),
                response_headers_json: "[]".to_string(),
                ..TrafficRecord::default()
            })
        };
        let first = row("/first")?;
        // A writer that does not pin put the same body 2 s before the deletion, and stores
        // its row only after the deletion has found the body unreferenced.
        std::fs::File::open(dir.join(&body[..2]).join(&body))?
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2))?;
        let gone = store.delete_traffic(&[first], &blobs)?;
        assert_eq!(gone.orphaned, vec![body.clone()]);
        assert_eq!(gone.kept_fresh, 1);
        assert!(old(first)?.is_none());
        let late = row("/late")?;
        assert!(old(late)?.is_some());
        assert_eq!(blobs.get(&body)?, b"late row body");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn a_deletion_removes_its_rows_while_a_writer_is_pinned_and_its_bodies_after()
    -> Result<(), TestError> {
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("phases")?;
        let body = put_aged(&blobs, &dir, b"phased body")?;
        let id = store.record_traffic(&TrafficRecord {
            method: "GET".to_string(),
            host: "phases.test".to_string(),
            path: "/".to_string(),
            response_blob_hash: Some(body.clone()),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..TrafficRecord::default()
        })?;
        let pin = crate::blobs::pin();
        let deletion = std::thread::spawn({
            let (store, blobs) = (store.clone(), blobs.clone());
            move || {
                store
                    .delete_traffic(&[id], &blobs)
                    .map_err(|e| e.to_string())
            }
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while store.get_traffic_by_id(id)?.is_some() {
            assert!(std::time::Instant::now() < deadline, "the row never went");
            std::thread::yield_now();
        }
        // The row is gone, but the body decision waits for the pinned writer.
        assert!(!deletion.is_finished());
        assert_eq!(blobs.get(&body)?, b"phased body");
        drop(pin);
        let gone = deletion.join().map_err(|_| "deletion panicked")??;
        assert_eq!((gone.deleted, gone.orphaned), (1, vec![body.clone()]));
        assert!(blobs.get(&body).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_body_whose_removal_fails_stays_queued_until_it_goes() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("failed-removal")?;
        let body = put_aged(&blobs, &dir, b"stuck body")?;
        let id = store.record_traffic(&TrafficRecord {
            method: "GET".to_string(),
            host: "stuck.test".to_string(),
            path: "/".to_string(),
            response_blob_hash: Some(body.clone()),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..TrafficRecord::default()
        })?;
        let folder = dir.join(&body[..2]);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500))?;
        let gone = store.delete_traffic(&[id], &blobs);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))?;
        let gone = gone?;
        assert_eq!(gone.blob_failures.len(), 1, "{gone:?}");
        assert_eq!(store.queued_blob_removals()?, vec![body.clone()]);

        let later = store.finish_blob_removals(&blobs)?;
        assert_eq!(later.orphaned, vec![body.clone()]);
        assert!(blobs.get(&body).is_err());
        assert!(store.queued_blob_removals()?.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn completing_a_row_with_another_request_body_queues_the_old_one() -> Result<(), TestError> {
        let store = seeded()?;
        let pending = |body: &str| TrafficRecord {
            method: "POST".to_string(),
            host: "intercept.test".to_string(),
            path: "/login".to_string(),
            request_blob_hash: Some(body.to_string()),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            state: crate::TrafficState::Pending,
            ..TrafficRecord::default()
        };
        let done = |body: &str| TrafficRecord {
            state: crate::TrafficState::Complete,
            status_code: 200,
            ..pending(body)
        };
        let same = store.record_traffic(&pending("kept-body"))?;
        assert!(store.complete_traffic(same, &done("kept-body"), "", "", None)?);
        assert!(store.queued_blob_removals()?.is_empty());

        // Intercept stripped the password: the body the pending row named is no one's now.
        let edited = store.record_traffic(&pending("password-body"))?;
        assert!(store.complete_traffic(edited, &done("stripped-body"), "", "", None)?);
        assert_eq!(
            store.queued_blob_removals()?,
            vec!["password-body".to_string()]
        );
        // A row no longer pending changes nothing, and queues nothing.
        assert!(!store.complete_traffic(edited, &done("other-body"), "", "", None)?);
        assert_eq!(
            store.queued_blob_removals()?,
            vec!["password-body".to_string()]
        );
        Ok(())
    }

    /// Move every queued removal's due time to now, as if the grace had passed.
    fn pass_grace(store: &WorkspaceStore) -> Result<usize, TestError> {
        let conn = store.conn.lock().map_err(|_| "store lock poisoned")?;
        Ok(conn.execute("UPDATE blob_removal_retries SET due_ms = 0", [])?)
    }

    #[test]
    fn a_body_kept_because_it_was_just_written_goes_once_the_grace_has_passed()
    -> Result<(), TestError> {
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("retry")?;
        let body = blobs.put(b"deleted password body", &crate::blobs::pin())?;
        let id = store.record_traffic(&TrafficRecord {
            method: "POST".to_string(),
            host: "retry.test".to_string(),
            path: "/login".to_string(),
            request_blob_hash: Some(body.clone()),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..TrafficRecord::default()
        })?;
        let gone = store.delete_traffic(&[id], &blobs)?;
        assert_eq!(gone.kept_fresh, 1);
        // Before the grace has passed, a later removal leaves it queued and on disk.
        assert_eq!(
            store.finish_blob_removals(&blobs)?.orphaned,
            Vec::<String>::new()
        );
        assert_eq!(blobs.get(&body)?, b"deleted password body");

        age(&dir, &body)?;
        assert_eq!(pass_grace(&store)?, 1);
        let later = store.finish_blob_removals(&blobs)?;
        assert_eq!((later.orphaned, later.kept_fresh), (vec![body.clone()], 0));
        assert!(blobs.get(&body).is_err(), "the deleted body is gone");
        assert_eq!(pass_grace(&store)?, 0, "nothing is left queued");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn discarding_bodies_whose_row_never_came_removes_only_unreferenced_ones()
    -> Result<(), TestError> {
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("discard")?;
        let (named, orphan) = (
            put_aged(&blobs, &dir, b"named elsewhere")?,
            put_aged(&blobs, &dir, b"pending exchange body")?,
        );
        store.record_traffic(&TrafficRecord {
            method: "GET".to_string(),
            host: "discard.test".to_string(),
            path: "/".to_string(),
            response_blob_hash: Some(named.clone()),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..TrafficRecord::default()
        })?;
        let fresh = blobs.put(b"just written", &crate::blobs::pin())?;
        let gone = store.discard_blobs(&[named.clone(), orphan.clone(), fresh.clone()], &blobs)?;
        let mut orphaned = vec![orphan.clone(), fresh.clone()];
        orphaned.sort();
        assert_eq!((gone.orphaned, gone.kept_fresh), (orphaned, 1));
        assert!(blobs.get(&orphan).is_err());
        assert_eq!(blobs.get(&named)?, b"named elsewhere");
        // The fresh one waits for the grace, queued.
        assert_eq!(blobs.get(&fresh)?, b"just written");
        assert_eq!(pass_grace(&store)?, 1);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn purging_a_host_or_everything_keeps_evidence_and_removes_bodies() -> Result<(), TestError> {
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("purge")?;
        let record = |host: &str, body: &str| {
            store.record_traffic(&TrafficRecord {
                method: "GET".to_string(),
                host: host.to_string(),
                path: "/".to_string(),
                response_blob_hash: Some(body.to_string()),
                request_headers_json: "[]".to_string(),
                response_headers_json: "[]".to_string(),
                ..TrafficRecord::default()
            })
        };
        let (proof_body, loose_body, other_body) = (
            put_aged(&blobs, &dir, b"proof")?,
            put_aged(&blobs, &dir, b"loose")?,
            put_aged(&blobs, &dir, b"other")?,
        );
        let proof = record("victim.test", &proof_body)?;
        let loose = record("victim.test", &loose_body)?;
        let other = record("other.test", &other_body)?;
        {
            let conn = store.conn.lock().map_err(|_| "store lock poisoned")?;
            conn.execute(
                "INSERT INTO finding_evidence (finding_id, traffic_id, created_at_ms) VALUES ('f1', ?1, 1)",
                params![proof],
            )?;
        }
        let host = store.purge_traffic_by_host("victim.test", &blobs)?;
        assert_eq!(host.deleted, 1);
        assert_eq!(
            host.kept_summary().as_deref(),
            Some("1 kept: evidence for a finding")
        );
        assert!(store.get_traffic_by_id(loose)?.is_none());
        assert!(store.get_traffic_by_id(other)?.is_some());
        assert!(blobs.get(&loose_body).is_err());

        let all = store.purge_all_traffic(&blobs)?;
        assert_eq!(
            all.kept.iter().map(|k| k.id).collect::<Vec<_>>(),
            vec![proof]
        );
        assert!(store.get_traffic_by_id(other)?.is_none());
        assert!(blobs.get(&other_body).is_err());
        assert_eq!(blobs.get(&proof_body)?, b"proof");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn deleting_thousands_of_exchanges_checks_their_bodies_by_index() -> Result<(), TestError> {
        let store = seeded()?;
        let (blobs, dir) = temp_blobs("bulk")?;
        let rows = 4_000_i64;
        {
            let mut conn = store.conn.lock().map_err(|_| "store lock poisoned")?;
            let tx = conn.transaction()?;
            {
                let mut insert = tx.prepare(
                    "INSERT INTO traffic_exchanges
                        (timestamp_ms, method, host, path, status_code, request_blob_hash,
                         response_blob_hash, request_headers_json, response_headers_json)
                     VALUES (1, 'GET', 'bulk.test', '/', 200, ?1, ?2, '[]', '[]')",
                )?;
                for i in 0..rows {
                    // Bodies never written to disk: only the reference check is measured.
                    insert.execute(params![
                        format!("{:064x}", 2 * i),
                        format!("{:064x}", 2 * i + 1)
                    ])?;
                }
            }
            tx.commit()?;
        }
        let started = std::time::Instant::now();
        let gone = store.purge_traffic_by_host("bulk.test", &blobs)?;
        let took = started.elapsed();
        assert_eq!(gone.deleted, usize::try_from(rows)?);
        assert_eq!(gone.orphaned.len(), usize::try_from(2 * rows)?);
        // One full scan of every referencing column per hash took minutes here.
        assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn migrations_0025_and_0026_prepare_an_old_database_for_deletions() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name != MIGRATION_0025_NAME)
        {
            apply_migration(&mut conn, name, sql)?;
        }
        conn.execute(
            "INSERT INTO traffic_exchanges
                (timestamp_ms, method, host, path, status_code, response_blob_hash)
             VALUES (1, 'GET', 'old.test', '/', 200, 'old-body')",
            [],
        )?;
        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        let conn = store
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (table, column) in super::super::BLOB_REFERENCES.into_iter().chain([
            ("finding_evidence", "traffic_id"),
            ("findings", "traffic_id"),
            ("task_goals", "proof_traffic_id"),
        ]) {
            let plan: Vec<String> = conn
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN SELECT 1 FROM {table} WHERE {column} = ?1"
                ))?
                .query_map(["x"], |row| row.get::<_, String>(3))?
                .collect::<Result<_, _>>()?;
            assert!(
                plan.iter()
                    .any(|step| step.contains("USING") && step.contains("INDEX")),
                "{table}.{column}: {plan:?}"
            );
        }
        let kept: String = conn.query_row(
            "SELECT response_blob_hash FROM traffic_exchanges WHERE host = 'old.test'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(kept, "old-body");
        let queued: i64 =
            conn.query_row("SELECT COUNT(*) FROM blob_removal_retries", [], |row| {
                row.get(0)
            })?;
        assert_eq!(queued, 0);
        Ok(())
    }

    #[test]
    fn provenance_param_count_hide_not_found_and_other_text() -> Result<(), StoreError> {
        let store = seeded()?;
        let id = store.record_traffic_with_fts(
            &TrafficRecord {
                method: "POST".to_string(),
                host: "shop.test".to_string(),
                path: "/login?next=%2F&lang=en".to_string(),
                status_code: 404,
                request_headers_json: r#"[["Content-Type","application/x-www-form-urlencoded"],["Cookie","sid=1; theme=dark"]]"#.to_string(),
                response_headers_json: r#"[["Content-Type","font/woff2"]]"#.to_string(),
                ..TrafficRecord::default()
            },
            "user=a&pass=b",
            "",
        )?;
        assert!(store.set_traffic_provenance(
            id,
            &crate::store::TrafficProvenance {
                edited: true,
                remote_ip: "10.0.0.7".to_string(),
                listener_port: Some(8080),
            },
        )?);
        let rows = query(&store, TrafficQueryFilter::default())?.rows;
        let row = rows.iter().find(|r| r.record.id == id);
        let Some(row) = row else {
            panic!("new row missing");
        };
        assert!(row.edited);
        assert_eq!(row.remote_ip, "10.0.0.7");
        assert_eq!(row.listener_port, Some(8080));
        // Two query pairs, two form pairs, two cookies.
        assert_eq!(row.param_count, Some(6));
        assert_eq!(row.mime_type, Some(MimeClass::Other));
        let untouched = rows.iter().find(|r| r.record.id == 1);
        assert!(untouched.is_some_and(|r| !r.edited && r.listener_port.is_none()));
        // text/plain is other text, not other binary.
        assert!(
            rows.iter()
                .any(|r| r.record.id == 5 && r.mime_type == Some(MimeClass::Text))
        );
        for column in [
            TrafficSortColumn::Edited,
            TrafficSortColumn::RemoteIp,
            TrafficSortColumn::ListenerPort,
            TrafficSortColumn::ParamCount,
        ] {
            let sorted = store.query_traffic(
                &TrafficQueryFilter::default(),
                TrafficSort {
                    column,
                    descending: true,
                },
                TrafficPage::default(),
            )?;
            assert_eq!(
                sorted.rows.first().map(|r| r.record.id),
                Some(id),
                "{column:?}"
            );
        }
        for column in [TrafficSortColumn::Cookies, TrafficSortColumn::Query] {
            let sorted = store.query_traffic(
                &TrafficQueryFilter::default(),
                TrafficSort {
                    column,
                    descending: false,
                },
                TrafficPage::default(),
            )?;
            assert_eq!(sorted.rows.len(), 7, "{column:?}");
        }

        let found = query(
            &store,
            TrafficQueryFilter {
                hide_not_found: true,
                ..TrafficQueryFilter::default()
            },
        )?;
        assert!(!ids(&found).contains(&id));
        assert_eq!(found.total, 6);
        let text_only = query(
            &store,
            TrafficQueryFilter {
                mime_classes: vec![MimeClass::Text],
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(ids(&text_only), vec![5]);
        let none = query(
            &store,
            TrafficQueryFilter {
                hide_all_mime: true,
                ..TrafficQueryFilter::default()
            },
        )?;
        assert_eq!(none.total, 0);
        Ok(())
    }

    #[test]
    fn migration_0021_splits_other_text_from_other_binary() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name != MIGRATION_0021_NAME)
        {
            apply_migration(&mut conn, name, sql)?;
        }
        for (path, headers) in [
            (
                "/notes.txt",
                r#"[["content-type","text/plain; charset=utf-8"]]"#,
            ),
            ("/font.woff2", r#"[["content-type","font/woff2"]]"#),
            ("/broken", "not json"),
        ] {
            conn.execute(
                "INSERT INTO traffic_exchanges
                    (timestamp_ms, method, host, path, status_code, response_headers_json, mime_type)
                 VALUES (1, 'GET', 'old.test', ?1, 200, ?2, 'other')",
                params![path, headers],
            )?;
        }
        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        let rows = query(&store, TrafficQueryFilter::default())?.rows;
        let mime = |path: &str| {
            rows.iter()
                .find(|r| r.record.path == path)
                .and_then(|r| r.mime_type)
        };
        assert_eq!(mime("/notes.txt"), Some(MimeClass::Text));
        assert_eq!(mime("/font.woff2"), Some(MimeClass::Other));
        assert_eq!(mime("/broken"), Some(MimeClass::Other));
        assert!(rows.iter().all(|r| r.param_count.is_none() && !r.edited));
        Ok(())
    }
}

#[cfg(test)]
mod whole_body_tests {
    use std::sync::Arc;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// An exchange whose response holds `needle` past the indexed start.
    fn long_exchange(store: &WorkspaceStore, path: &str, hash: &str) -> Result<i64, StoreError> {
        let body = format!("{}needle", "a".repeat(100_000));
        store.record_traffic_timed(
            &TrafficRecord {
                method: "GET".into(),
                host: "app.test".into(),
                path: path.into(),
                status_code: 200,
                response_blob_hash: Some(hash.into()),
                response_headers_json: "[]".into(),
                request_headers_json: "[]".into(),
                ..TrafficRecord::default()
            },
            "",
            &body,
            None,
        )
    }

    fn search(
        store: &WorkspaceStore,
        term: &str,
        negate: bool,
    ) -> Result<TrafficQueryResult, StoreError> {
        let filter = TrafficQueryFilter {
            search: Some(TrafficSearch {
                term: term.into(),
                negate,
                ..TrafficSearch::default()
            }),
            ..TrafficQueryFilter::default()
        };
        store.query_traffic(&filter, TrafficSort::default(), TrafficPage::default())
    }

    fn filtered(
        store: &WorkspaceStore,
        expression: &str,
    ) -> Result<TrafficQueryResult, StoreError> {
        let filter = TrafficQueryFilter {
            expression: Some(expression.into()),
            ..TrafficQueryFilter::default()
        };
        store.query_traffic(&filter, TrafficSort::default(), TrafficPage::default())
    }

    #[test]
    fn search_reads_past_the_indexed_start_and_never_guesses() -> TestResult {
        let unread = WorkspaceStore::open_in_memory()?;
        long_exchange(&unread, "/big", "big")?;
        // Without the bodies, neither the search nor its negation can list the row.
        for negate in [false, true] {
            let found = search(&unread, "needle", negate)?;
            assert_eq!((found.total, found.unread), (0, 1), "negate {negate}");
        }
        assert_eq!(
            filtered(&unread, "not resp.body contains needle")?.unread,
            1
        );
        assert_eq!(filtered(&unread, "resp.body contains aaaa")?.total, 1);

        let store = unread.clone().with_body_reader(Arc::new(|hash, _| {
            (hash == "big").then(|| format!("{}needle", "a".repeat(100_000)).into_bytes())
        }));
        let found = search(&store, "needle", false)?;
        assert_eq!((found.total, found.unread), (1, 0));
        let found = search(&store, "needle", true)?;
        assert_eq!((found.total, found.unread), (0, 0));
        assert_eq!(filtered(&store, "resp.body contains needle")?.total, 1);
        assert_eq!(filtered(&store, "needle")?.total, 1);
        assert_eq!(filtered(&store, "not resp.body contains needle")?.total, 0);
        Ok(())
    }

    #[test]
    fn a_bare_string_searches_the_messages_and_caido_form_is_read() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        store.record_traffic_timed(
            &TrafficRecord {
                method: "GET".into(),
                host: "app.test".into(),
                path: "/a?id=7".into(),
                status_code: 500,
                request_headers_json: r#"[["X-Trace","abc"]]"#.into(),
                response_headers_json: "[]".into(),
                ..TrafficRecord::default()
            },
            "",
            "stack trace here",
            None,
        )?;
        for hit in [
            r#""stack trace""#,
            "x-trace",
            r#"req.method.eq:"GET""#,
            r#"req.path.cont:"/a""#,
            r#"req.query.like:"id=%""#,
            r#"resp.code.gte:500"#,
            r#"resp.raw.cont:"trace""#,
            r#"req.host.regex:"^app\.""#,
            r#"req.method.ncont:"POST" and resp.code.lt:600"#,
        ] {
            assert_eq!(filtered(&store, hit)?.total, 1, "{hit}");
        }
        for miss in [
            "nothing-there",
            r#"req.method.ne:"GET""#,
            r#"resp.raw.ncont:"trace""#,
            r#"req.query.nlike:"id=_""#,
        ] {
            assert_eq!(filtered(&store, miss)?.total, 0, "{miss}");
        }
        Ok(())
    }

    #[test]
    fn a_search_reads_each_body_once_and_no_media() -> TestResult {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&reads);
        let store = WorkspaceStore::open_in_memory()?.with_body_reader(Arc::new(move |_, _| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(b"needle".to_vec())
        }));
        long_exchange(&store, "/big", "big")?;
        for (path, content_type) in [("/logo", "image/png"), ("/font", "font/woff2")] {
            store.record_traffic_timed(
                &TrafficRecord {
                    method: "GET".into(),
                    host: "app.test".into(),
                    path: path.into(),
                    status_code: 200,
                    response_blob_hash: Some(path.into()),
                    response_headers_json: format!(r#"[["Content-Type","{content_type}"]]"#),
                    request_headers_json: "[]".into(),
                    ..TrafficRecord::default()
                },
                "",
                "",
                None,
            )?;
        }
        for _ in 0..3 {
            let found = search(&store, "needle", false)?;
            assert_eq!((found.total, found.unread), (1, 0));
        }
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(search(&store, "other", false)?.total, 0);
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
        Ok(())
    }
}

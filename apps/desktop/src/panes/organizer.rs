//! Organizer pane: stash request/response evidence into named collections, triage with statuses
//! and notes, inspect full raw messages from the blob store, copy messages, or send them to
//! Repeater.
//!
//! Workspace collections, notes, status triage, and BlobStore-backed item persistence.

use std::cmp::Ordering;
use std::rc::Rc;

use penta_core::store::{
    NewOrganizerItem, ORGANIZER_DEFAULT_COLLECTION_ID, OrganizerCollection, OrganizerFilter,
    OrganizerItem, OrganizerStatus,
};
use penta_core::{BlobStore, HeaderList, TrafficTool, WorkspaceStore};
use weft::kit::{ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{
    Act, Align, Builtin, ContextEvent, Cursor, Cx, El, Role, SortOrder, TextAlign, Theme, col, el,
    icon, list, row,
};

use crate::App;
use crate::host::Host;
use crate::http_text::parse_request;
use crate::panes::message::{self, MenuKind, Message};
use crate::panes::{Pane, editor, repeater};
use crate::theme;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space};

/// Most items one listing returns (`organizer_cmds.rs`).
const ORGANIZER_LIST_LIMIT: usize = 5_000;
const SIDEBAR_W: f32 = 224.0;
const COLLECTION_PANEL_W: f32 = 320.0;
const MANUAL_PANEL_W: f32 = 520.0;
const TOOLBAR: &str = "organizer-toolbar";
const NEW_BTN: &str = "organizer-new-collection-btn";
const EDIT_BTN: &str = "organizer-edit-collection-btn";

pub const ALL_STATUSES: [(OrganizerStatus, &str); 5] = [
    (OrganizerStatus::New, "New"),
    (OrganizerStatus::InProgress, "In progress"),
    (OrganizerStatus::Postponed, "Postponed"),
    (OrganizerStatus::Done, "Done"),
    (OrganizerStatus::Ignored, "Ignored"),
];

pub fn status_label(status: OrganizerStatus) -> &'static str {
    match status {
        OrganizerStatus::New => "New",
        OrganizerStatus::InProgress => "In progress",
        OrganizerStatus::Postponed => "Postponed",
        OrganizerStatus::Done => "Done",
        OrganizerStatus::Ignored => "Ignored",
    }
}

fn status_tone(status: OrganizerStatus) -> Tone {
    match status {
        OrganizerStatus::New => Tone::Accent,
        OrganizerStatus::InProgress => Tone::Neutral,
        OrganizerStatus::Postponed => Tone::Warning,
        OrganizerStatus::Done => Tone::Success,
        OrganizerStatus::Ignored => Tone::Neutral,
    }
}

fn status_rank(status: OrganizerStatus) -> u8 {
    match status {
        OrganizerStatus::New => 0,
        OrganizerStatus::InProgress => 1,
        OrganizerStatus::Postponed => 2,
        OrganizerStatus::Done => 3,
        OrganizerStatus::Ignored => 4,
    }
}

fn tool_db_str(tool: TrafficTool) -> &'static str {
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

// ---- Data models & pure helpers ----------------------------------------------------------

/// A message to stash, as raw HTTP text (`organizer_cmds::StashInput`).
#[derive(Debug, Clone)]
pub struct StashInput {
    pub collection_id: i64,
    pub tool: String,
    pub method: String,
    pub url: String,
    pub request_raw: String,
    pub response_raw: Option<String>,
    pub source_traffic_id: Option<i64>,
}

/// Full stashed item with request and optional response loaded from `BlobStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizerItemDetail {
    pub item: OrganizerItem,
    pub request_raw: String,
    pub response_raw: Option<String>,
    /// The content type and bytes of the source exchange's response when it is a picture:
    /// the stashed response is text, so Render reads the picture from History.
    pub picture_source: Option<(String, Vec<u8>)>,
}

/// The content type and body bytes (decoded of any content encoding) of exchange `id`'s
/// response, when it is an `image/` one that is still stored.
fn source_picture(store: &WorkspaceStore, blobs: &BlobStore, id: i64) -> Option<(String, Vec<u8>)> {
    let record = store.get_traffic_by_id(id).ok()??;
    let headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
    let content_type = headers.get_joined("content-type")?;
    if !content_type
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("image/")
    {
        return None;
    }
    let raw = blobs.get(record.response_blob_hash.as_deref()?).ok()?;
    let body = match headers.get_joined("content-encoding") {
        Some(enc) => {
            penta_proxy::encoding::decode_http_body(Some(&enc), &raw, MAX_PICTURE_BYTES)
                .ok()?
                .bytes
        }
        None if raw.len() <= MAX_PICTURE_BYTES => raw,
        None => return None,
    };
    Some((content_type, body))
}

/// The largest picture Render shows.
const MAX_PICTURE_BYTES: usize = 16 * 1024 * 1024;

/// Status code from a raw response's status line (`HTTP/1.1 404 Not Found`).
pub fn response_status(raw: &str) -> Option<u16> {
    let line = raw.lines().next()?;
    let mut parts = line.split_whitespace();
    parts
        .next()
        .filter(|version| version.starts_with("HTTP/"))?;
    parts.next()?.parse().ok()
}

/// Split `scheme://host[:port]/path?query` into `(host, path)`.
pub fn split_item_url(url: &str) -> (String, String) {
    let rest = url.split_once("://").map_or(url, |(_, after)| after);
    match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let host = rest[..idx].to_string();
            let tail = &rest[idx..];
            let path = if tail.starts_with('/') {
                tail.to_string()
            } else {
                format!("/{tail}")
            };
            (host, path)
        }
        None if url.contains("://") => (rest.to_string(), "/".to_string()),
        None => (String::new(), url.to_string()),
    }
}

fn format_time(ms: i64) -> String {
    if ms <= 0 {
        return "—".to_string();
    }
    let secs = ms.div_euclid(1000).rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

fn format_len(len: Option<i64>) -> String {
    match len {
        None => "—".to_string(),
        Some(n) if n < 0 => "—".to_string(),
        Some(n) if n < 1024 => n.to_string(),
        Some(n) if n < 1024 * 1024 => format!("{:.1}K", n as f64 / 1024.0),
        Some(n) => format!("{:.1}M", n as f64 / (1024.0 * 1024.0)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortColumn {
    Time,
    Tool,
    Method,
    Host,
    Path,
    StatusCode,
    Length,
    Status,
    Notes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrganizerSort {
    pub column: SortColumn,
    pub descending: bool,
}

impl Default for OrganizerSort {
    fn default() -> Self {
        Self {
            column: SortColumn::Time,
            descending: true,
        }
    }
}

pub fn next_sort(current: OrganizerSort, column: SortColumn) -> OrganizerSort {
    if current.column == column {
        OrganizerSort {
            column,
            descending: !current.descending,
        }
    } else {
        OrganizerSort {
            column,
            descending: column == SortColumn::Time,
        }
    }
}

pub fn sort_items(items: &[OrganizerItem], sort: OrganizerSort) -> Vec<OrganizerItem> {
    let mut out = items.to_vec();
    out.sort_by(|a, b| {
        let ord = match sort.column {
            SortColumn::Time => a.created_ms.cmp(&b.created_ms),
            SortColumn::Tool => a
                .tool
                .to_ascii_lowercase()
                .cmp(&b.tool.to_ascii_lowercase()),
            SortColumn::Method => a
                .method
                .to_ascii_lowercase()
                .cmp(&b.method.to_ascii_lowercase()),
            SortColumn::Host => split_item_url(&a.url)
                .0
                .to_ascii_lowercase()
                .cmp(&split_item_url(&b.url).0.to_ascii_lowercase()),
            SortColumn::Path => split_item_url(&a.url)
                .1
                .to_ascii_lowercase()
                .cmp(&split_item_url(&b.url).1.to_ascii_lowercase()),
            SortColumn::StatusCode => a
                .status_code
                .map_or(-1i32, i32::from)
                .cmp(&b.status_code.map_or(-1i32, i32::from)),
            SortColumn::Length => a
                .response_len
                .unwrap_or(-1)
                .cmp(&b.response_len.unwrap_or(-1)),
            SortColumn::Status => status_rank(a.status).cmp(&status_rank(b.status)),
            SortColumn::Notes => a
                .notes
                .to_ascii_lowercase()
                .cmp(&b.notes.to_ascii_lowercase()),
        };
        let directed = if sort.descending { ord.reverse() } else { ord };
        if directed == Ordering::Equal {
            b.id.cmp(&a.id)
        } else {
            directed
        }
    });
    out
}

/// Core stash persistence: stores raw request/response in `BlobStore` and inserts metadata into
/// `WorkspaceStore`. Extracted so unit tests can exercise it directly.
pub fn stash_into_store(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    input: StashInput,
) -> Result<OrganizerItem, String> {
    // Pinned from writing the bodies until the item names them (see `penta_core::blobs::pin`).
    let pin = penta_core::blobs::pin();
    let request_blob_hash = blobs
        .put(input.request_raw.as_bytes(), &pin)
        .map_err(|e| e.to_string())?;
    let response_blob_hash = input
        .response_raw
        .as_deref()
        .map(|raw| blobs.put(raw.as_bytes(), &pin))
        .transpose()
        .map_err(|e| e.to_string())?;
    let response = input.response_raw.as_deref();
    store
        .stash_organizer_item(&NewOrganizerItem {
            collection_id: input.collection_id,
            tool: input.tool,
            method: input.method,
            url: input.url,
            status_code: response.and_then(response_status),
            response_len: response.and_then(|raw| i64::try_from(raw.len()).ok()),
            request_blob_hash,
            response_blob_hash,
            source_traffic_id: input.source_traffic_id,
        })
        .map_err(|e| e.to_string())
}

/// Load a stashed item and decode its request and response blobs (`organizer_cmds::organizer_get_item`).
pub fn load_item_detail(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    id: i64,
) -> Result<OrganizerItemDetail, String> {
    let item = store
        .organizer_item(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Organizer item #{id} no longer exists."))?;
    let read_blob = |hash: &str| {
        blobs
            .get(hash)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|e| e.to_string())
    };
    let request_raw = read_blob(&item.request_blob_hash)?;
    let response_raw = item
        .response_blob_hash
        .as_deref()
        .map(read_blob)
        .transpose()?;
    let picture_source = item
        .source_traffic_id
        .and_then(|traffic| source_picture(store, blobs, traffic));
    Ok(OrganizerItemDetail {
        item,
        request_raw,
        response_raw,
        picture_source,
    })
}

// ---- Host calls --------------------------------------------------------------------------

impl Host {
    pub fn organizer_list_collections(
        &self,
    ) -> impl Future<Output = Result<Vec<OrganizerCollection>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.organizer_collections())
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn organizer_create_collection(
        &self,
        name: String,
    ) -> impl Future<Output = Result<OrganizerCollection, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.create_organizer_collection(&name))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn organizer_rename_collection(
        &self,
        id: i64,
        name: String,
    ) -> impl Future<Output = Result<bool, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.rename_organizer_collection(id, &name))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn organizer_delete_collection(
        &self,
        id: i64,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.delete_organizer_collection(id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn organizer_clear_collection(
        &self,
        id: i64,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.clear_organizer_collection(id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn organizer_list_items(
        &self,
        filter: OrganizerFilter,
    ) -> impl Future<Output = Result<Vec<OrganizerItem>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store.list_organizer_items(&filter, ORGANIZER_LIST_LIMIT)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
        }
    }

    pub fn organizer_get_item(
        &self,
        id: i64,
    ) -> impl Future<Output = Result<OrganizerItemDetail, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || load_item_detail(&store, &blobs, id))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    pub fn organizer_stash(
        &self,
        input: StashInput,
    ) -> impl Future<Output = Result<OrganizerItem, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || stash_into_store(&store, &blobs, input))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    /// Stash the most recently recorded traffic exchange into `collection_id`.
    pub fn organizer_stash_latest_traffic(
        &self,
        collection_id: i64,
    ) -> impl Future<Output = Result<OrganizerItem, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let list = store.list_traffic(1).map_err(|e| e.to_string())?;
                let Some(rec) = list.into_iter().next() else {
                    return Err("No recorded traffic yet to stash.".to_string());
                };
                let id = rec.id;
                let tool = tool_db_str(rec.tool).to_string();
                let method = rec.method.clone();
                let url = crate::host::record_url(&rec);
                let req_headers = penta_core::HeaderList::from_json(&rec.request_headers_json)
                    .unwrap_or_default();
                let resp_headers = penta_core::HeaderList::from_json(&rec.response_headers_json)
                    .unwrap_or_default();
                let req_body = rec
                    .request_blob_hash
                    .as_deref()
                    .and_then(|h| blobs.get(h).ok())
                    .map(|b| {
                        penta_proxy::decode_body_for_text(
                            req_headers.get_joined("content-encoding").as_deref(),
                            &b,
                        )
                    })
                    .unwrap_or_default();
                let resp_body = rec
                    .response_blob_hash
                    .as_deref()
                    .and_then(|h| blobs.get(h).ok())
                    .map(|b| {
                        penta_proxy::decode_body_for_text(
                            resp_headers.get_joined("content-encoding").as_deref(),
                            &b,
                        )
                    })
                    .unwrap_or_default();
                let ver = if rec.http_version.is_empty() {
                    "HTTP/1.1"
                } else {
                    rec.http_version.as_str()
                };
                let path = if rec.path.is_empty() {
                    "/"
                } else {
                    rec.path.as_str()
                };
                let mut req_lines = vec![format!("{} {path} {ver}", rec.method)];
                if !req_headers.contains("host") {
                    req_lines.push(format!("Host: {}", rec.host));
                }
                req_lines.extend(req_headers.iter().map(|(k, v)| format!("{k}: {v}")));
                let request_raw = format!("{}\n\n{req_body}", req_lines.join("\n"));

                let has_resp =
                    rec.status_code > 0 || !resp_headers.is_empty() || !resp_body.is_empty();
                let response_raw = has_resp.then(|| {
                    let reason = crate::host::reason_phrase(rec.status_code);
                    let start = format!("{ver} {} {reason}", rec.status_code)
                        .trim_end()
                        .to_string();
                    let mut resp_lines = vec![start];
                    resp_lines.extend(resp_headers.iter().map(|(k, v)| format!("{k}: {v}")));
                    format!("{}\n\n{resp_body}", resp_lines.join("\n"))
                });
                stash_into_store(
                    &store,
                    &blobs,
                    StashInput {
                        collection_id,
                        tool,
                        method,
                        url,
                        request_raw,
                        response_raw,
                        source_traffic_id: Some(id),
                    },
                )
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    pub fn organizer_update_item(
        &self,
        id: i64,
        status: Option<OrganizerStatus>,
        notes: Option<String>,
    ) -> impl Future<Output = Result<OrganizerItem, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .update_organizer_item(id, status, notes.as_deref())
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("Organizer item #{id} no longer exists."))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    pub fn organizer_move_items(
        &self,
        ids: Vec<i64>,
        collection_id: i64,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.move_organizer_items(&ids, collection_id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn organizer_set_highlight(
        &self,
        ids: Vec<i64>,
        color: &'static str,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.set_organizer_highlight(&ids, color))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn organizer_delete_items(
        &self,
        ids: Vec<i64>,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.delete_organizer_items(&ids))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }
}

// ---- Pane state --------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfirmAction {
    Clear,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenSelect {
    CompactCollection,
    ItemStatus,
    MoveCollection,
}

/// The popover panel open, at most one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    Filter,
    Columns,
    NewCollection,
    EditCollection,
    Manual,
}

/// What the message menu was opened on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MenuTarget {
    Item(i64),
    Detail,
}

pub struct State {
    collections: Vec<OrganizerCollection>,
    collection_id: i64,
    items: Vec<OrganizerItem>,
    statuses: Vec<OrganizerStatus>,
    search: String,
    sort: OrganizerSort,
    selected_id: Option<i64>,
    detail: Option<OrganizerItemDetail>,
    notes_draft: String,
    new_collection_name: String,
    renaming: Option<String>,
    confirming: Option<ConfirmAction>,
    open_select: Option<OpenSelect>,
    panel: Option<Panel>,
    /// Table columns turned off in Table settings, by id.
    hidden_cols: Vec<&'static str>,
    /// The share of the height the table takes over the detail.
    split_ratio: ui::SplitState,
    menu: ContextMenuModel,
    menu_target: Option<MenuTarget>,
    manual_method: String,
    manual_url: String,
    manual_request: String,
    manual_response: String,
    loaded: bool,
    /// Bumped by each item listing; a listing that answers after a newer one was asked for
    /// (a search typed on) is dropped.
    items_query: u64,
    /// The shown item's request as edited in the request view (the Inspector, Convert
    /// selection, the request edits), by item id. Not saved: a stashed item stays the evidence
    /// it was; Send to Repeater and the message menu take the edited request.
    request_draft: Option<(i64, String)>,
    /// The Inspector shows in place of the response.
    inspector: bool,
    /// The Inspector's new rows and last refused edit.
    pub(crate) inspector_state: editor::InspectorState,
    /// The response shows rendered (a picture, an HTML outline) instead of raw.
    render: bool,
    /// The shown item's Render, worked out once per item (`editor::Rendered::of`).
    rendered: Option<(i64, editor::Rendered)>,
    /// The scheme of the URL pasted as request, which the edited request goes to.
    paste_scheme: Option<String>,
    /// Paste URL as request: the URL field's text while it is open.
    paste_url: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            collections: Vec::new(),
            collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
            items: Vec::new(),
            statuses: Vec::new(),
            search: String::new(),
            sort: OrganizerSort::default(),
            selected_id: None,
            detail: None,
            notes_draft: String::new(),
            new_collection_name: String::new(),
            renaming: None,
            confirming: None,
            open_select: None,
            panel: None,
            hidden_cols: Vec::new(),
            split_ratio: ui::SplitState::new(0.45),
            menu: ContextMenuModel::new(),
            menu_target: None,
            manual_method: "GET".to_string(),
            manual_url: "https://example.com/".to_string(),
            manual_request: "GET / HTTP/1.1\nHost: example.com\n\n".to_string(),
            manual_response: String::new(),
            loaded: false,
            items_query: 0,
            request_draft: None,
            inspector: false,
            inspector_state: editor::InspectorState::default(),
            render: false,
            rendered: None,
            paste_scheme: None,
            paste_url: None,
        }
    }
}

impl State {
    fn current_collection(&self) -> Option<&OrganizerCollection> {
        self.collections.iter().find(|c| c.id == self.collection_id)
    }

    fn filter(&self) -> OrganizerFilter {
        OrganizerFilter {
            collection_id: Some(self.collection_id),
            statuses: self.statuses.clone(),
            tools: Vec::new(),
            text: self.search.clone(),
        }
    }
}

// ---- Lifecycle & actions -----------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.organizer.loaded {
        reload_all(app);
    }
}

fn reload_all(app: &mut App) {
    reload_collections(app);
    reload_items(app);
}

fn reload_collections(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.organizer_list_collections(), |app, _, result| {
        app.organizer.loaded = true;
        match result {
            Ok(cols) => {
                let active = app.organizer.collection_id;
                if !cols.is_empty() && !cols.iter().any(|c| c.id == active) {
                    app.organizer.collection_id = ORGANIZER_DEFAULT_COLLECTION_ID;
                    reload_items(app);
                }
                app.organizer.collections = cols;
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to load collections: {e}")),
        }
    });
}

fn reload_items(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let filter = app.organizer.filter();
    app.organizer.items_query += 1;
    let query = app.organizer.items_query;
    app.spawn(host.organizer_list_items(filter), move |app, _, result| {
        if app.organizer.items_query != query {
            return;
        }
        app.organizer.loaded = true;
        match result {
            Ok(items) => {
                let sel = app.organizer.selected_id;
                app.organizer.items = items;
                if let Some(id) = sel {
                    if app.organizer.items.iter().any(|i| i.id == id) {
                        load_detail(app, id);
                    } else {
                        app.organizer.selected_id = None;
                        app.organizer.detail = None;
                        app.organizer.notes_draft.clear();
                    }
                }
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to load items: {e}")),
        }
    });
}

fn load_detail(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.organizer_get_item(id), move |app, _, result| {
        if app.organizer.selected_id != Some(id) {
            return;
        }
        match result {
            Ok(detail) => apply_detail(&mut app.organizer, detail),
            Err(e) => {
                app.organizer.detail = None;
                app.toast(Tone::Danger, e);
            }
        }
    });
}

/// Show a freshly loaded item. The notes field takes the stored notes, unless this reloads the
/// shown item (after a status change or a move) and the field holds unsaved edits to it.
fn apply_detail(o: &mut State, mut detail: OrganizerItemDetail) {
    let unsaved = o
        .detail
        .as_ref()
        .is_some_and(|d| d.item.id == detail.item.id && d.item.notes != o.notes_draft);
    if !unsaved {
        o.notes_draft.clone_from(&detail.item.notes);
    }
    let id = detail.item.id;
    if o.request_draft.as_ref().is_some_and(|(d, _)| *d != id) {
        o.request_draft = None;
        o.paste_scheme = None;
        o.paste_url = None;
    }
    let source = detail.picture_source.take();
    if o.rendered.as_ref().is_none_or(|(r, _)| *r != id) {
        o.rendered = detail.response_raw.as_deref().map(|resp| {
            let raw = editor::raw::Raw::parse(resp);
            let content_type = raw.header("content-type").unwrap_or_default();
            (
                id,
                editor::Rendered::of(content_type, raw.body.as_bytes(), source),
            )
        });
    }
    o.detail = Some(detail);
}

/// The shown item's request: the edited one when there is one, else the stashed one.
fn shown_request(o: &State) -> Option<&str> {
    let d = o.detail.as_ref()?;
    Some(match &o.request_draft {
        Some((id, text)) if *id == d.item.id => text.as_str(),
        _ => d.request_raw.as_str(),
    })
}

/// The URL the shown request goes to: the stashed item's, unless the request was edited.
fn shown_url(o: &State) -> Option<String> {
    let d = o.detail.as_ref()?;
    let req = shown_request(o)?;
    if o.request_draft.is_none() {
        return Some(d.item.url.clone());
    }
    Some(draft_url(&d.item.url, req, o.paste_scheme.as_deref()))
}

/// The URL an edited request goes to: the scheme of the URL pasted as request (`pasted`), else
/// the item's; the Host header's host, else the item's; the request line's target.
fn draft_url(item_url: &str, request: &str, pasted: Option<&str>) -> String {
    let raw = editor::raw::Raw::parse(request);
    let (_, target, _) = raw.request_line();
    let scheme = pasted.unwrap_or_else(|| item_url.split_once("://").map_or("https", |(s, _)| s));
    let host = raw
        .header("host")
        .map(str::to_string)
        .unwrap_or_else(|| split_item_url(item_url).0);
    format!("{scheme}://{host}{target}")
}

fn set_request_draft(app: &mut App, text: String) {
    if let Some(d) = &app.organizer.detail {
        let id = d.item.id;
        app.organizer.request_draft = (text != d.request_raw).then_some((id, text));
        if app.organizer.request_draft.is_none() {
            app.organizer.paste_scheme = None;
        }
    }
}

/// Paste URL as request: the typed URL becomes a GET in the request view.
fn paste_url_as_request(app: &mut App) {
    let Some(typed) = app.organizer.paste_url.clone() else {
        return;
    };
    let current = shown_request(&app.organizer).map(editor::raw::Raw::parse);
    match editor::raw::request_for_url(&typed, current.as_ref()) {
        Some((url, text)) => {
            set_request_draft(app, text);
            app.organizer.paste_scheme = url.split_once("://").map(|(s, _)| s.to_string());
            app.organizer.paste_url = None;
        }
        None => app.toast(Tone::Warning, "Enter an http(s) URL or a host name."),
    }
}

fn set_highlight(app: &mut App, id: i64, color: &'static str) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.organizer_set_highlight(vec![id], color),
        |app, _, result| match result {
            Ok(_) => reload_items(app),
            Err(e) => app.toast(Tone::Danger, format!("Highlight not saved: {e}")),
        },
    );
}

fn select_collection(app: &mut App, id: i64) {
    let o = &mut app.organizer;
    o.collection_id = id;
    o.selected_id = None;
    o.detail = None;
    o.notes_draft.clear();
    o.renaming = None;
    o.confirming = None;
    o.open_select = None;
    reload_items(app);
}

fn select_item(app: &mut App, id: i64) {
    app.organizer.selected_id = Some(id);
    app.organizer.open_select = None;
    load_detail(app, id);
}

fn create_collection(app: &mut App) {
    let name = app.organizer.new_collection_name.trim().to_string();
    if name.is_empty() {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.organizer_create_collection(name),
        |app, _, result| match result {
            Ok(created) => {
                app.organizer.new_collection_name.clear();
                app.toast(
                    Tone::Success,
                    format!("Created collection \"{}\".", created.name),
                );
                app.organizer.collection_id = created.id;
                app.organizer.selected_id = None;
                app.organizer.detail = None;
                reload_all(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Could not create collection: {e}")),
        },
    );
}

fn save_rename(app: &mut App) {
    let Some(name) = app.organizer.renaming.clone() else {
        return;
    };
    let name = name.trim().to_string();
    if name.is_empty() {
        return;
    }
    let id = app.organizer.collection_id;
    let Some(host) = app.host.clone() else { return };
    app.organizer.renaming = None;
    app.spawn(
        host.organizer_rename_collection(id, name),
        |app, _, result| match result {
            Ok(_) => {
                app.toast(Tone::Success, "Collection renamed.");
                reload_collections(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Rename failed: {e}")),
        },
    );
}

fn clear_collection(app: &mut App) {
    let id = app.organizer.collection_id;
    let name = app
        .organizer
        .current_collection()
        .map(|c| c.name.clone())
        .unwrap_or_else(|| "collection".to_string());
    let Some(host) = app.host.clone() else { return };
    app.organizer.confirming = None;
    app.organizer.selected_id = None;
    app.organizer.detail = None;
    app.spawn(
        host.organizer_clear_collection(id),
        move |app, _, result| match result {
            Ok(n) => {
                app.toast(Tone::Neutral, format!("Cleared {n} item(s) from {name}."));
                reload_all(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Clear failed: {e}")),
        },
    );
}

fn delete_collection(app: &mut App) {
    let id = app.organizer.collection_id;
    if id == ORGANIZER_DEFAULT_COLLECTION_ID {
        return;
    }
    let name = app
        .organizer
        .current_collection()
        .map(|c| c.name.clone())
        .unwrap_or_else(|| "collection".to_string());
    let Some(host) = app.host.clone() else { return };
    app.organizer.confirming = None;
    app.organizer.collection_id = ORGANIZER_DEFAULT_COLLECTION_ID;
    app.organizer.selected_id = None;
    app.organizer.detail = None;
    app.spawn(
        host.organizer_delete_collection(id),
        move |app, _, result| match result {
            Ok(moved) => {
                app.toast(
                    Tone::Neutral,
                    format!("Deleted {name}; moved {moved} item(s) to Default."),
                );
                reload_all(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Delete failed: {e}")),
        },
    );
}

fn stash_latest_traffic(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let col_id = app.organizer.collection_id;
    app.spawn(
        host.organizer_stash_latest_traffic(col_id),
        |app, _, result| match result {
            Ok(item) => {
                app.toast(
                    Tone::Success,
                    format!("Stashed {} {} (#{})", item.method, item.url, item.id),
                );
                app.organizer.selected_id = Some(item.id);
                reload_all(app);
            }
            Err(e) => app.toast(Tone::Warning, e),
        },
    );
}

fn submit_manual_stash(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let o = &app.organizer;
    let url = o.manual_url.trim().to_string();
    let req = o.manual_request.clone();
    if url.is_empty() || req.trim().is_empty() {
        app.toast(Tone::Warning, "Enter a URL and raw HTTP request to stash.");
        return;
    }
    let method = if o.manual_method.trim().is_empty() {
        "GET".to_string()
    } else {
        o.manual_method.trim().to_ascii_uppercase()
    };
    let resp = (!o.manual_response.trim().is_empty()).then(|| o.manual_response.clone());
    let input = StashInput {
        collection_id: o.collection_id,
        tool: "manual".to_string(),
        method,
        url,
        request_raw: req,
        response_raw: resp,
        source_traffic_id: None,
    };
    app.spawn(host.organizer_stash(input), |app, _, result| match result {
        Ok(item) => {
            app.organizer.panel = None;
            app.organizer.selected_id = Some(item.id);
            app.toast(Tone::Success, format!("Stashed manual item #{}.", item.id));
            reload_all(app);
        }
        Err(e) => app.toast(Tone::Danger, format!("Stash failed: {e}")),
    });
}

fn update_item_status(app: &mut App, id: i64, status: OrganizerStatus) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.organizer_update_item(id, Some(status), None),
        |app, _, result| match result {
            Ok(_) => reload_items(app),
            Err(e) => app.toast(Tone::Danger, format!("Status update failed: {e}")),
        },
    );
}

fn save_item_notes(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    let notes = app.organizer.notes_draft.clone();
    app.spawn(
        host.organizer_update_item(id, None, Some(notes)),
        |app, _, result| match result {
            Ok(_) => {
                app.toast(Tone::Success, "Notes saved.");
                reload_items(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Notes save failed: {e}")),
        },
    );
}

fn move_item(app: &mut App, id: i64, target_col_id: i64) {
    let Some(host) = app.host.clone() else { return };
    let target_name = app
        .organizer
        .collections
        .iter()
        .find(|c| c.id == target_col_id)
        .map(|c| c.name.clone())
        .unwrap_or_else(|| "collection".to_string());
    app.spawn(
        host.organizer_move_items(vec![id], target_col_id),
        move |app, _, result| match result {
            Ok(_) => {
                app.toast(Tone::Success, format!("Moved item to {target_name}."));
                reload_all(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Move failed: {e}")),
        },
    );
}

fn delete_item(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.organizer.selected_id = None;
    app.organizer.detail = None;
    app.organizer.notes_draft.clear();
    app.spawn(
        host.organizer_delete_items(vec![id]),
        |app, _, result| match result {
            Ok(_) => {
                app.toast(Tone::Neutral, "Item deleted.");
                reload_all(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Delete failed: {e}")),
        },
    );
}

fn send_to_repeater(app: &mut App, act: &mut Act) {
    let o = &app.organizer;
    let (Some(request), Some(url)) = (shown_request(o).map(str::to_string), shown_url(o)) else {
        return;
    };
    let body = parse_request(&request)
        .map(|r| r.body.into_bytes())
        .unwrap_or_default();
    repeater::load_request(app, act, &url, request, body);
}

/// What stashing `msg` into the shown collection stores.
fn stash_input(collection_id: i64, msg: &Message) -> StashInput {
    let tool = if msg.source.is_empty() {
        "manual".to_string()
    } else {
        msg.source.to_ascii_lowercase()
    };
    StashInput {
        collection_id,
        tool,
        method: msg.method.clone(),
        url: msg.url.clone(),
        request_raw: msg.request.clone(),
        response_raw: msg.response.clone(),
        source_traffic_id: msg.record,
    }
}

/// Load `msg` into this tool and show it (`panes::message::send`): it is stashed into the
/// shown collection and chosen.
pub fn receive(app: &mut App, act: &mut Act, msg: &Message) {
    app.open_pane(act, Pane::Organizer);
    let Some(host) = app.host.clone() else { return };
    let input = stash_input(app.organizer.collection_id, msg);
    app.spawn(host.organizer_stash(input), |app, _, result| match result {
        Ok(item) => {
            app.toast(
                Tone::Success,
                format!("Stashed {} {} in Organizer.", item.method, item.url),
            );
            app.organizer.selected_id = Some(item.id);
            reload_all(app);
        }
        Err(e) => app.toast(Tone::Danger, format!("Stash failed: {e}")),
    });
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    let o = &mut app.organizer;
    o.panel = open.then_some(panel);
    o.open_select = None;
    o.confirming = None;
    if open && panel == Panel::EditCollection {
        o.renaming = o.current_collection().map(|c| c.name.clone());
    }
}

fn toggle_status(app: &mut App, st: OrganizerStatus) {
    let o = &mut app.organizer;
    if let Some(pos) = o.statuses.iter().position(|s| *s == st) {
        o.statuses.remove(pos);
    } else {
        o.statuses.push(st);
    }
    reload_items(app);
}

/// The message of item `id`: read in full when it is the one shown, else what its row knows
/// (the menu reads a recorded exchange's request when it needs it).
fn item_message(o: &State, id: i64) -> Option<Message> {
    if let Some(d) = o.detail.as_ref().filter(|d| d.item.id == id) {
        let mut msg = Message::from_organizer(d);
        if let (Some(request), Some(url)) = (shown_request(o), shown_url(o))
            && o.request_draft.is_some()
        {
            // The edited request is not the recorded exchange any more.
            msg = Message::from_raw(&url, request.to_string(), msg.response, "Organizer");
        }
        return Some(msg);
    }
    let item = o.items.iter().find(|i| i.id == id)?;
    let (host, _) = split_item_url(&item.url);
    Some(Message {
        method: item.method.clone(),
        url: item.url.clone(),
        host,
        record: item.source_traffic_id,
        source: "Organizer".to_string(),
        ..Message::default()
    })
}

fn message_menu(app: &App, cx: &Cx) -> Vec<MenuOption<App>> {
    let o = &app.organizer;
    if !o.menu.is_open() {
        return Vec::new();
    }
    let id = match o.menu_target {
        Some(MenuTarget::Item(id)) => id,
        Some(MenuTarget::Detail) => match &o.detail {
            Some(d) => d.item.id,
            None => return Vec::new(),
        },
        None => return Vec::new(),
    };
    let Some(msg) = item_message(o, id) else {
        return Vec::new();
    };
    let row = o.items.iter().find(|i| i.id == id);
    let has_notes = row.is_some_and(|i| !i.notes.is_empty());
    let current = row.map_or("", |i| i.highlight.as_str());
    let kind = MenuKind::default()
        .highlight_with(current, move |s: &mut App, color| {
            set_highlight(s, id, color)
        })
        .note(
            if has_notes {
                "Edit note…"
            } else {
                "Add note…"
            },
            move |s: &mut App, act| {
                if s.organizer.selected_id != Some(id) {
                    select_item(s, id);
                }
                act.focus("organizer-notes-input:input");
            },
        )
        .delete("Delete item", move |s: &mut App, _| delete_item(s, id));
    message::menu(app, cx, &msg, kind)
}

fn open_menu(app: &mut App, target: MenuTarget, at: weft::Point) {
    if let MenuTarget::Item(id) = target
        && app.organizer.selected_id != Some(id)
    {
        select_item(app, id);
    }
    app.organizer.menu_target = Some(target);
    app.organizer.menu.open_at(at);
}

// ---- Sizing helpers ----------------------------------------------------------------------

fn control_w(t: &Theme, words: &str, has_icon: bool) -> f32 {
    let tk = Tokens::of(t);
    ui::text_w(tk.text.body.size, words)
        + 2.0 * tk.block
        + if has_icon { tk.icon + tk.gap } else { 0.0 }
}

// ---- Collections -------------------------------------------------------------------------

fn sidebar_view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let o = &app.organizer;

    let new_open = o.panel == Some(Panel::NewCollection);
    let edit_open = o.panel == Some(Panel::EditCollection);
    let new_btn = ui::icon_button(cx, NEW_BTN, "New collection", Builtin::Plus)
        .selected(new_open)
        .on_press(move |s: &mut App, _| set_panel(s, Panel::NewCollection, !new_open))
        .build(cx)
        .tooltip("New collection")
        .children(new_open.then(|| new_collection_panel(app, cx, NEW_BTN)));
    let edit_btn = ui::icon_button(cx, EDIT_BTN, "Edit collection", Builtin::Sliders)
        .selected(edit_open)
        .disabled(o.current_collection().is_none())
        .on_press(move |s: &mut App, _| set_panel(s, Panel::EditCollection, !edit_open))
        .build(cx)
        .tooltip("Edit collection")
        .children(edit_open.then(|| edit_collection_panel(app, cx, EDIT_BTN)));

    let mut list_col = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "organizer-collections",
        ui::Surface::Island,
    );
    if !o.loaded && app.host.is_some() {
        list_col = list_col.child(
            row()
                .w_full()
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .align(Align::Center)
                .child(ui::text::label(t, "Loading collections…").color(t.colors.text_muted)),
        );
    }
    for c in &o.collections {
        let active = c.id == o.collection_id;
        let id = c.id;
        let mut item = row()
            .key(format!("organizer-col-{id}"))
            .role(Role::Row)
            .w_full()
            .h(tk.row_h)
            .pad_xy(tk.inset, 0.0)
            .gap(tk.gap)
            .align(Align::Center)
            .cursor(Cursor::Pointer)
            .selected(active)
            .hover_fill(if active {
                ui::color::selection(t)
            } else {
                ui::color::hover(t)
            })
            .on_press(move |app: &mut App| select_collection(app, id))
            .child(
                ui::text::body(t, c.name.clone())
                    .color(if active {
                        t.colors.text_strong
                    } else {
                        t.colors.text_body
                    })
                    .max_lines(1)
                    .tooltip(c.name.clone())
                    .w(0.0)
                    .min_w(0.0)
                    .grow(1.0),
            )
            .child(
                ui::text::figure(t, c.item_count.to_string())
                    .color(t.colors.text_muted)
                    .shrink(0.0),
            );
        if active {
            item = item.fill(ui::color::selection(t));
        }
        list_col = list_col.child(item);
    }

    col()
        .key("organizer-sidebar")
        .w(SIDEBAR_W)
        .shrink(0.0)
        .h_full()
        .fill(ui::color::well(t))
        .child(ui::section_header(
            cx,
            "organizer-collections-head",
            "Collections",
            [new_btn, edit_btn],
        ))
        .child(list_col)
}

fn new_collection_panel(app: &App, cx: &Cx, anchor: &str) -> El<App> {
    let o = &app.organizer;
    let can_add = !o.new_collection_name.trim().is_empty();
    ui::popover_panel("organizer-new-panel", anchor, "New collection")
        .width(COLLECTION_PANEL_W)
        .child(form::field(
            cx,
            "organizer-new-collection-field",
            "Name",
            ui::field(
                cx,
                "organizer-new-collection",
                "New collection name",
                o.new_collection_name.clone(),
            )
            .placeholder("IDOR triage")
            .on_change(|app: &mut App, _, v| app.organizer.new_collection_name = v)
            .on_submit(|app: &mut App, _| create_collection(app))
            .build(cx)
            .w_full(),
        ))
        .child(
            row().w_full().child(el().grow(1.0)).child(
                ui::button(cx, "organizer-add-collection", "Create", Kind::Primary)
                    .disabled(!can_add)
                    .on_press(|app: &mut App, _| create_collection(app))
                    .build(cx),
            ),
        )
        .on_close(|s: &mut App, _| s.organizer.panel = None)
        .build(cx)
}

fn edit_collection_panel(app: &App, cx: &Cx, anchor: &str) -> El<App> {
    let t = cx.theme();
    let o = &app.organizer;
    let mut panel = ui::popover_panel("organizer-edit-panel", anchor, "Collection")
        .width(COLLECTION_PANEL_W)
        .on_close(|s: &mut App, _| {
            s.organizer.panel = None;
            s.organizer.renaming = None;
            s.organizer.confirming = None;
        });
    let Some(cur) = o.current_collection() else {
        return panel.build(cx);
    };
    let draft = o.renaming.clone().unwrap_or_else(|| cur.name.clone());
    panel = panel
        .child(form::field(
            cx,
            "organizer-rename-field",
            "Name",
            ui::field(
                cx,
                "organizer-rename-input",
                "Collection name",
                draft.clone(),
            )
            .placeholder("Name")
            .on_change(|app: &mut App, _, v| app.organizer.renaming = Some(v))
            .on_submit(|app: &mut App, _| save_rename(app))
            .build(cx)
            .w_full(),
        ))
        .child(
            row().w_full().child(el().grow(1.0)).child(
                ui::button(cx, "organizer-rename-save", "Rename", Kind::Quiet)
                    .disabled(draft.trim().is_empty() || draft == cur.name)
                    .on_press(|app: &mut App, _| save_rename(app))
                    .build(cx),
            ),
        );

    let confirm_clear = o.confirming == Some(ConfirmAction::Clear);
    let clear_label = if confirm_clear {
        format!("Delete all {} items?", cur.item_count)
    } else {
        "Clear collection".to_string()
    };
    let mut danger = vec![
        ui::button(cx, "organizer-clear-col", &clear_label, Kind::Danger)
            .disabled(cur.item_count == 0)
            .on_press(|app: &mut App, _| {
                if app.organizer.confirming == Some(ConfirmAction::Clear) {
                    clear_collection(app);
                } else {
                    app.organizer.confirming = Some(ConfirmAction::Clear);
                }
            })
            .build(cx),
    ];
    if o.collection_id != ORGANIZER_DEFAULT_COLLECTION_ID {
        let del_label = if o.confirming == Some(ConfirmAction::Delete) {
            "Confirm delete"
        } else {
            "Delete collection"
        };
        danger.push(
            ui::button(cx, "organizer-delete-col", del_label, Kind::Danger)
                .on_press(|app: &mut App, _| {
                    if app.organizer.confirming == Some(ConfirmAction::Delete) {
                        delete_collection(app);
                    } else {
                        app.organizer.confirming = Some(ConfirmAction::Delete);
                    }
                })
                .build(cx),
        );
    }
    panel
        .child(
            ui::text::label(t, "Deleting a collection moves its items to Default.")
                .color(t.colors.text_muted),
        )
        .child(ui::controls(cx, danger))
        .build(cx)
}

// ---- Toolbar & panels --------------------------------------------------------------------

fn main_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let o = &app.organizer;
    let compact = Size::of(width) == Size::Compact;

    let search_w = if compact {
        (width * 0.4).clamp(120.0, 200.0)
    } else {
        control_w(t, "Search method, URL or notes", true).clamp(170.0, 260.0)
    };
    let search = ui::field(
        cx,
        "organizer-search",
        "Search Organizer items",
        o.search.clone(),
    )
    .placeholder(if compact {
        "Search items"
    } else {
        "Search method, URL or notes"
    })
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|app: &mut App, _, v| {
        app.organizer.search = v;
        reload_items(app);
    })
    .build(cx)
    .w(search_w);

    let mut bar = ui::toolbar(TOOLBAR, width);
    if compact {
        let selected_idx = o.collections.iter().position(|c| c.id == o.collection_id);
        let col_ids: Vec<i64> = o.collections.iter().map(|c| c.id).collect();
        let sel = ui::select("organizer-compact-col", "Collection")
            .options(o.collections.iter().map(|c| c.name.clone()))
            .selected(selected_idx)
            .open(o.open_select == Some(OpenSelect::CompactCollection))
            .on_open(|app: &mut App, open| {
                app.organizer.open_select = open.then_some(OpenSelect::CompactCollection);
            })
            .on_choose(move |app: &mut App, idx| {
                if let Some(&id) = col_ids.get(idx) {
                    select_collection(app, id);
                }
            })
            .max_w(140.0)
            .build(cx);
        bar = bar.start(Item::new(sel, 140.0));
    }
    bar = bar.start(Item::new(search, search_w));

    let filter = (o.panel == Some(Panel::Filter)).then(|| {
        let mut opts = ui::option_list("organizer-status", "Item status");
        for (st, label) in ALL_STATUSES {
            opts = opts.option(
                format!(
                    "organizer-status-{}",
                    label.to_ascii_lowercase().replace(' ', "-")
                ),
                label,
                "",
                o.statuses.contains(&st),
            );
        }
        ui::popover_panel("organizer-filter-panel", "organizer-filter", "Filter")
            .child(
                opts.on_toggle(|s: &mut App, _, i, _| {
                    if let Some(&(st, _)) = ALL_STATUSES.get(i) {
                        toggle_status(s, st);
                    }
                })
                .on_all(|s: &mut App, _, all| {
                    s.organizer.statuses = if all {
                        ALL_STATUSES.iter().map(|(st, _)| *st).collect()
                    } else {
                        Vec::new()
                    };
                    reload_items(s);
                })
                .build(cx),
            )
            .on_reset(!o.statuses.is_empty(), |s: &mut App, _| {
                s.organizer.statuses.clear();
                reload_items(s);
            })
            .on_close(|s: &mut App, _| s.organizer.panel = None)
            .build(cx)
    });
    let columns = (o.panel == Some(Panel::Columns)).then(|| {
        let cols: Vec<ui::Column<'_>> = ORG_COLS
            .iter()
            .map(|c| ui::Column {
                id: c.id,
                title: c.title,
                shown: !o.hidden_cols.contains(&c.id),
            })
            .collect();
        ui::popover_panel(
            "organizer-columns-panel",
            "organizer-columns",
            "Table settings",
        )
        .child(ui::table_settings(
            cx,
            "organizer-col",
            &cols,
            |s: &mut App, _, i| {
                if let Some(c) = ORG_COLS.get(i) {
                    let hidden = &mut s.organizer.hidden_cols;
                    if let Some(at) = hidden.iter().position(|h| *h == c.id) {
                        hidden.remove(at);
                    } else {
                        hidden.push(c.id);
                    }
                }
            },
        ))
        .on_reset(!o.hidden_cols.is_empty(), |s: &mut App, _| {
            s.organizer.hidden_cols.clear();
        })
        .on_close(|s: &mut App, _| s.organizer.panel = None)
        .build(cx)
    });

    let selected = o.detail.as_ref().map(|d| d.item.id);
    bar = bar
        .filter(
            cx,
            "organizer-filter",
            o.statuses.len(),
            |s, on| set_panel(s, Panel::Filter, on),
            filter,
        )
        .table_settings(
            cx,
            "organizer-columns",
            |s, on| set_panel(s, Panel::Columns, on),
            columns,
        )
        .more(
            MenuOption::new("Manual stash…")
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| set_panel(s, Panel::Manual, true)),
        )
        .more(
            MenuOption::new("Delete item")
                .icon(Builtin::Trash)
                .disabled(selected.is_none())
                .on_press(move |s: &mut App, _| {
                    if let Some(id) = selected {
                        delete_item(s, id);
                    }
                }),
        );
    if compact {
        bar = bar
            .more(
                MenuOption::new("New collection…")
                    .on_press(|s: &mut App, _| set_panel(s, Panel::NewCollection, true)),
            )
            .more(
                MenuOption::new("Edit collection…")
                    .on_press(|s: &mut App, _| set_panel(s, Panel::EditCollection, true)),
            );
    }
    let mut out = bar.build(app, cx);
    // Panels opened from More hang under its button.
    let more = format!("{TOOLBAR}-more");
    match o.panel {
        Some(Panel::Manual) => out = out.child(manual_stash_panel(app, cx, &more)),
        Some(Panel::NewCollection) if compact => {
            out = out.child(new_collection_panel(app, cx, &more));
        }
        Some(Panel::EditCollection) if compact => {
            out = out.child(edit_collection_panel(app, cx, &more));
        }
        _ => {}
    }
    out
}

fn manual_stash_panel(app: &App, cx: &Cx, anchor: &str) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let o = &app.organizer;
    ui::popover_panel("organizer-manual-panel", anchor, "Manual stash")
        .width(MANUAL_PANEL_W)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .child(form::field(
                    cx,
                    "organizer-manual-method-field",
                    "Method",
                    ui::field(
                        cx,
                        "organizer-manual-method",
                        "Method",
                        o.manual_method.clone(),
                    )
                    .placeholder("GET")
                    .on_change(|app: &mut App, _, v| app.organizer.manual_method = v)
                    .build(cx)
                    .w(88.0),
                ))
                .child(
                    form::field(
                        cx,
                        "organizer-manual-url-field",
                        "URL",
                        ui::field(cx, "organizer-manual-url", "URL", o.manual_url.clone())
                            .placeholder("https://example.com/api")
                            .on_change(|app: &mut App, _, v| app.organizer.manual_url = v)
                            .build(cx)
                            .w_full(),
                    )
                    .w(0.0)
                    .grow(1.0),
                ),
        )
        .child(form::field(
            cx,
            "organizer-manual-req-field",
            "Request",
            ui::text_area(
                "organizer-manual-req",
                "Raw HTTP request",
                o.manual_request.clone(),
            )
            .placeholder("GET / HTTP/1.1\nHost: example.com\n\n")
            .mono()
            .height(112.0)
            .on_change(|app: &mut App, _, v| app.organizer.manual_request = v)
            .build(cx),
        ))
        .child(form::field(
            cx,
            "organizer-manual-res-field",
            "Response (optional)",
            ui::text_area(
                "organizer-manual-res",
                "Raw HTTP response (optional)",
                o.manual_response.clone(),
            )
            .placeholder("HTTP/1.1 200 OK\n\n")
            .mono()
            .height(112.0)
            .on_change(|app: &mut App, _, v| app.organizer.manual_response = v)
            .build(cx),
        ))
        .child(
            row().w_full().child(el().grow(1.0)).child(
                ui::button(cx, "organizer-manual-save", "Stash", Kind::Primary)
                    .on_press(|app: &mut App, _| submit_manual_stash(app))
                    .build(cx),
            ),
        )
        .on_close(|s: &mut App, _| s.organizer.panel = None)
        .build(cx)
}

// ---- Items table -------------------------------------------------------------------------

struct OrgCol {
    id: &'static str,
    title: &'static str,
    width: f32,
    sort: SortColumn,
    numeric: bool,
    keep: u8,
}

const ORG_COLS: [OrgCol; 9] = [
    OrgCol {
        id: "time",
        title: "Time",
        width: 84.0,
        sort: SortColumn::Time,
        numeric: false,
        keep: 2,
    },
    OrgCol {
        id: "tool",
        title: "Tool",
        width: 76.0,
        sort: SortColumn::Tool,
        numeric: false,
        keep: 3,
    },
    OrgCol {
        id: "method",
        title: "Method",
        width: 72.0,
        sort: SortColumn::Method,
        numeric: false,
        keep: 8,
    },
    OrgCol {
        id: "host",
        title: "Host",
        width: 140.0,
        sort: SortColumn::Host,
        numeric: false,
        keep: 6,
    },
    OrgCol {
        id: "path",
        title: "Path",
        width: 180.0,
        sort: SortColumn::Path,
        numeric: false,
        keep: 9,
    },
    OrgCol {
        id: "status_code",
        title: "Status",
        width: 68.0,
        sort: SortColumn::StatusCode,
        numeric: true,
        keep: 7,
    },
    OrgCol {
        id: "length",
        title: "Length",
        width: 68.0,
        sort: SortColumn::Length,
        numeric: true,
        keep: 1,
    },
    OrgCol {
        id: "status",
        title: "Item status",
        width: 104.0,
        sort: SortColumn::Status,
        numeric: false,
        keep: 5,
    },
    OrgCol {
        id: "notes",
        title: "Notes",
        width: 140.0,
        sort: SortColumn::Notes,
        numeric: false,
        keep: 4,
    },
];

/// The shown columns that fit `room`, least kept dropped first, Path taking what is left.
fn fit_cols(room: f32, hidden: &[&str]) -> Vec<(usize, f32)> {
    let mut cols: Vec<usize> = (0..ORG_COLS.len())
        .filter(|&i| !hidden.contains(&ORG_COLS[i].id))
        .collect();
    let path_min = 120.0;
    let least = |cols: &[usize]| -> f32 {
        cols.iter()
            .map(|&i| if i == 4 { path_min } else { ORG_COLS[i].width })
            .sum()
    };
    while cols.len() > 2 && least(&cols) > room {
        if let Some(at) = (0..cols.len()).min_by_key(|&at| ORG_COLS[cols[at]].keep) {
            cols.remove(at);
        } else {
            break;
        }
    }
    let mut widths: Vec<(usize, f32)> = cols.iter().map(|&i| (i, ORG_COLS[i].width)).collect();
    let total: f32 = widths.iter().map(|(_, w)| w).sum();
    if let Some(at) = cols
        .iter()
        .position(|&i| i == 4)
        .or(cols.len().checked_sub(1))
    {
        let (_, w) = &mut widths[at];
        *w = (*w + room - total).max(if cols[at] == 4 { path_min } else { *w });
    }
    widths
}

fn items_table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let o = &app.organizer;
    let sorted: Rc<[OrganizerItem]> = Rc::from(sort_items(&o.items, o.sort));

    if !o.loaded && app.host.is_some() {
        return ui::empty_state(cx, "organizer-items-loading", "Loading items…", None, None);
    }
    if sorted.is_empty() {
        let filtering = !o.search.trim().is_empty() || !o.statuses.is_empty();
        let (title, msg) = if filtering {
            (
                "No matching items",
                "Clear the search, or the status filter.",
            )
        } else {
            (
                "No items in this collection",
                "Send a message here from any message's menu, or use Stash latest in the header.",
            )
        };
        return ui::empty_state(cx, "organizer-items-empty", title, Some(msg), None);
    }

    let cols: Rc<[(usize, f32)]> = Rc::from(fit_cols(width.max(260.0), &o.hidden_cols));
    let min_w: f32 = cols.iter().map(|(_, w)| *w).sum();
    let ink = grid::Ink::of(t);
    let selected_id = o.selected_id;

    let mut head = row()
        .role(Role::Row)
        .w_full()
        .min_w(min_w)
        .h(ink.row_h)
        .fill(ui::color::island(t))
        .align(Align::Center);
    for (d, &(ci, w)) in cols.iter().enumerate() {
        let c = &ORG_COLS[ci];
        let active = o.sort.column == c.sort;
        let sort_col = c.sort;
        let mut cell = grid::header_cell(&ink, d, w, c.title, c.numeric)
            .key(format!("organizer-grid:h:{}", c.id))
            .gap(space::XS)
            .hover_fill(ink.hover)
            .cursor(Cursor::Pointer)
            .on_press(move |app: &mut App| {
                app.organizer.sort = next_sort(app.organizer.sort, sort_col);
            });
        if active {
            cell = cell
                .sort_order(if o.sort.descending {
                    SortOrder::Descending
                } else {
                    SortOrder::Ascending
                })
                .child(
                    icon(if o.sort.descending {
                        Builtin::ArrowDown
                    } else {
                        Builtin::ArrowUp
                    })
                    .size(ink.size)
                    .color(t.colors.text_strong)
                    .el()
                    .shrink(0.0),
                );
        }
        head = head.child(cell);
    }
    head = head.child(
        el().absolute()
            .left(0.0)
            .right(0.0)
            .bottom(0.0)
            .h(1.0)
            .fill(ink.line),
    );

    let count = sorted.len();
    let cols_body = Rc::clone(&cols);
    let rows_list = list(
        "organizer-grid",
        count,
        {
            let sorted = Rc::clone(&sorted);
            move |i| format!("organizer-item-{}", sorted[i].id)
        },
        move |_app: &App, cx: &Cx, i| {
            let t = cx.theme();
            let ink = grid::Ink::of(t);
            let item = &sorted[i];
            let id = item.id;
            let chosen = selected_id == Some(id);
            let (host, path) = split_item_url(&item.url);
            let cells = cols_body.iter().enumerate().map(|(d, &(ci, w))| {
                let inner = match ORG_COLS[ci].id {
                    "time" => Some(grid::data(&ink, format_time(item.created_ms), ink.muted)),
                    "tool" => Some(grid::data(&ink, item.tool.clone(), ink.body)),
                    "method" => Some(grid::data(
                        &ink,
                        item.method.clone(),
                        theme::method_color(t, &item.method),
                    )),
                    "host" => Some(grid::data(&ink, host.clone(), ink.body).tooltip(host.clone())),
                    "path" => Some(grid::data(&ink, path.clone(), ink.body).tooltip(path.clone())),
                    "status_code" => {
                        let s = item
                            .status_code
                            .map_or_else(|| "—".to_string(), |c| c.to_string());
                        let col = theme::status_color(t, item.status_code);
                        Some(grid::data(&ink, s, col).text_align(TextAlign::End))
                    }
                    "length" => Some(
                        grid::data(&ink, format_len(item.response_len), ink.muted)
                            .text_align(TextAlign::End),
                    ),
                    "status" => Some(ui::tag(
                        cx,
                        status_label(item.status),
                        status_tone(item.status),
                    )),
                    "notes" => (!item.notes.is_empty()).then(|| {
                        grid::data(&ink, item.notes.clone(), ink.muted).tooltip(item.notes.clone())
                    }),
                    _ => None,
                };
                grid::cell(&ink, d, w, inner)
            });
            let tint = theme::highlight_color(t, &item.highlight)
                .map(|c| theme::highlight_tint(c, chosen));
            grid::row_of(&ink, chosen, tint, min_w, cells)
                .key(format!("organizer-item-{id}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| select_item(app, id))
                .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                    open_menu(app, MenuTarget::Item(id), ev.at);
                })
        },
    );

    col()
        .key("organizer-table-region")
        .w_full()
        .h_full()
        .child(head.shrink(0.0))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "organizer-table-scroll", ui::Surface::Island)
                .child(rows_list.w_full()),
        )
}

// ---- Detail view -------------------------------------------------------------------------

fn raw_message_well(
    cx: &Cx,
    key: &str,
    title: &str,
    text_opt: Option<&str>,
    empty_msg: &str,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let copy_btn = text_opt.filter(|s| !s.is_empty()).map(|s| {
        let content = s.to_string();
        let label = format!("Copy {}", title.to_ascii_lowercase());
        let copied_msg = format!("{title} copied.");
        ui::icon_button(cx, &format!("{key}-copy"), &label, Builtin::Copy)
            .on_press(move |app: &mut App, act| {
                act.copy(content.clone());
                app.toast(Tone::Neutral, copied_msg.clone());
            })
            .build(cx)
            .tooltip(label)
    });

    let head = ui::section_header(cx, &format!("{key}-head"), title, copy_btn);

    let body = match text_opt.filter(|s| !s.is_empty()) {
        Some(raw) => {
            let version = ui::text_version(raw);
            ui::code_view(format!("{key}-view"), raw.to_string(), version).build(cx)
        }
        None => col()
            .key(format!("{key}-empty"))
            .w_full()
            .grow(1.0)
            .h(0.0)
            .pad(tk.inset)
            .fill(ui::color::well(t))
            .center()
            .child(
                ui::text::body(t, empty_msg)
                    .color(t.colors.text_muted)
                    .text_align(TextAlign::Center),
            ),
    };

    col()
        .key(key)
        .w_full()
        .h_full()
        .child(head)
        .child(body)
        .on_context_menu_with(|app: &mut App, _, ev: ContextEvent| {
            open_menu(app, MenuTarget::Detail, ev.at);
        })
}

/// The request view's text area key (its field is `<key>:area`).
const REQ_AREA: &str = "organizer-req-edit";
const REQ_MENU: &str = "organizer-req-edit-menu";

/// The request view: the raw request, editable (not saved: see `State::request_draft`), its
/// Edit menu (Convert selection, Change request method, Change body encoding, Paste URL as
/// request, Revert), the Inspector toggle and Copy.
fn request_well(app: &App, cx: &Cx) -> El<App> {
    let o = &app.organizer;
    let text = shown_request(o).unwrap_or_default().to_string();
    let edited = o.request_draft.is_some();
    let apply: editor::OnText = std::sync::Arc::new(|s: &mut App, _, t| set_request_draft(s, t));
    let items = editor::edit_menu(cx, &text, REQ_AREA, &apply, |s: &mut App, _| {
        s.organizer.paste_url = Some(String::new());
    });
    let revert = edited.then(|| {
        ui::button(cx, "organizer-req-revert", "Revert", Kind::Ghost)
            .on_press(|s: &mut App, _| {
                s.organizer.request_draft = None;
                s.organizer.paste_scheme = None;
                s.organizer.paste_url = None;
            })
            .build(cx)
            .tooltip("Back to the stashed request")
    });
    let copy = {
        let content = text.clone();
        ui::icon_button(cx, "organizer-req-copy", "Copy request", Builtin::Copy)
            .on_press(move |app: &mut App, act| {
                act.copy(content.clone());
                app.toast(Tone::Neutral, "Request copied.");
            })
            .build(cx)
            .tooltip("Copy request")
    };
    let inspector = ui::chip_toggle(cx, "organizer-inspector", "Inspector", o.inspector)
        .on_change(|s: &mut App, _, on| s.organizer.inspector = on)
        .build(cx);
    let title = if edited { "Request, edited" } else { "Request" };
    let head = ui::section_header(
        cx,
        "organizer-req-head",
        title,
        revert.into_iter().chain([
            editor::edit_dropdown(app, cx, REQ_MENU, items),
            inspector,
            copy,
        ]),
    );
    let scope = o
        .detail
        .as_ref()
        .map(|d| d.item.id.to_string())
        .unwrap_or_default();
    let area = ui::bounded_text_area(REQ_AREA, "Request", scope, &text)
        .mono()
        .fill()
        .on_change(|s: &mut App, _, t| set_request_draft(s, t))
        .build(cx)
        .grow(1.0);
    let paste = o.paste_url.as_ref().map(|typed| {
        ui::popover_panel("organizer-paste-url", REQ_MENU, "Paste URL as request")
            .width(320.0)
            .child(
                ui::field(cx, "organizer-paste-url-input", "URL", typed.clone())
                    .placeholder("https://host/path?query")
                    .on_change(|s: &mut App, _, v| s.organizer.paste_url = Some(v))
                    .on_submit(|s: &mut App, _| paste_url_as_request(s))
                    .build(cx),
            )
            .child(
                ui::button(
                    cx,
                    "organizer-paste-url-use",
                    "Use as request",
                    Kind::Primary,
                )
                .disabled(typed.trim().is_empty())
                .on_press(|s: &mut App, _| paste_url_as_request(s))
                .build(cx),
            )
            .on_close(|s: &mut App, _| s.organizer.paste_url = None)
            .build(cx)
    });
    col()
        .key("organizer-req")
        .w_full()
        .h_full()
        .child(head)
        .child(col().w_full().grow(1.0).h(0.0).child(area))
        .children(paste)
        .on_context_menu_with(|app: &mut App, _, ev: ContextEvent| {
            open_menu(app, MenuTarget::Detail, ev.at);
        })
}

/// The Inspector over the shown request (edits go to the request view) and the stashed
/// response's headers (read-only: the response is evidence).
fn inspector_well(app: &App, cx: &Cx, detail: &OrganizerItemDetail) -> El<App> {
    let o = &app.organizer;
    let request = shown_request(o).unwrap_or_default();
    let msg = Message {
        request: request.to_string(),
        response: detail.response_raw.clone(),
        ..Message::default()
    };
    let selected = editor::selected_text(cx, REQ_AREA, request);
    let edits = editor::Edits::new(&o.inspector_state, |s: &mut App| {
        &mut s.organizer.inspector_state
    })
    .on_request(|s: &mut App, _, t| set_request_draft(s, t));
    col()
        .key("organizer-inspector-well")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "organizer-inspector-head",
            "Inspector",
            [],
        ))
        .child(editor::inspector(
            cx,
            "organizer-inspector-body",
            &msg,
            selected,
            Some(edits),
        ))
}

/// The response view: raw, or rendered (a picture, an HTML outline).
fn response_well(app: &App, cx: &Cx, detail: &OrganizerItemDetail) -> El<App> {
    let o = &app.organizer;
    let Some(resp) = detail.response_raw.as_deref().filter(|r| !r.is_empty()) else {
        return raw_message_well(
            cx,
            "organizer-res",
            "Response",
            None,
            "No response was stashed with this item.",
        );
    };
    if !o.render {
        return raw_message_well(cx, "organizer-res", "Response", Some(resp), "")
            .child(render_switch(cx, o.render));
    }
    let body = match o.rendered.as_ref().filter(|(id, _)| *id == detail.item.id) {
        Some((_, rendered)) => editor::render_view(cx, "organizer-res-render", rendered),
        None => ui::loading_state(cx, "organizer-res-render", "Reading the response"),
    };
    col()
        .key("organizer-res")
        .w_full()
        .h_full()
        .child(ui::section_header(cx, "organizer-res-head", "Response", []))
        .child(body)
        .child(render_switch(cx, o.render))
}

/// Raw or Render, under the response.
fn render_switch(cx: &Cx, render: bool) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .key("organizer-res-mode-row")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::XS)
        .child(
            ui::segmented("organizer-res-mode", "Response view", ["Raw", "Render"])
                .selected(Some(usize::from(render)))
                .on_select(|s: &mut App, _, i| s.organizer.render = i == 1)
                .build(cx),
        )
}

fn detail_region(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let o = &app.organizer;

    let Some(detail) = o
        .detail
        .as_ref()
        .filter(|d| Some(d.item.id) == o.selected_id)
    else {
        let (key, title, msg) = if o.selected_id.is_some() {
            ("organizer-detail-loading", "Loading item…", None)
        } else {
            (
                "organizer-detail-empty",
                "Select an item",
                Some("Its request and response, notes and status show here."),
            )
        };
        return ui::empty_state(cx, key, title, msg, None);
    };

    let item = &detail.item;
    let id = item.id;
    let compact = Size::of(width) == Size::Compact;

    let status_idx = ALL_STATUSES.iter().position(|(s, _)| *s == item.status);
    let status_sel = ui::select("organizer-detail-status", "Item status")
        .options(ALL_STATUSES.iter().map(|(_, l)| *l))
        .selected(status_idx)
        .open(o.open_select == Some(OpenSelect::ItemStatus))
        .on_open(|app: &mut App, open| {
            app.organizer.open_select = open.then_some(OpenSelect::ItemStatus);
        })
        .on_choose(move |app: &mut App, idx| {
            if let Some(&(st, _)) = ALL_STATUSES.get(idx) {
                update_item_status(app, id, st);
            }
        })
        .max_w(140.0)
        .build(cx);

    let col_idx = o
        .collections
        .iter()
        .position(|c| c.id == item.collection_id);
    let col_ids: Vec<i64> = o.collections.iter().map(|c| c.id).collect();
    let move_sel = ui::select("organizer-detail-move", "Collection")
        .options(o.collections.iter().map(|c| c.name.clone()))
        .selected(col_idx)
        .open(o.open_select == Some(OpenSelect::MoveCollection))
        .on_open(|app: &mut App, open| {
            app.organizer.open_select = open.then_some(OpenSelect::MoveCollection);
        })
        .on_choose(move |app: &mut App, idx| {
            if let Some(&target) = col_ids.get(idx) {
                move_item(app, id, target);
            }
        })
        .max_w(160.0)
        .build(cx);

    let notes_dirty = o.notes_draft != item.notes;
    let notes_row = row()
        .key("organizer-notes-row")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "organizer-notes-input",
                "Item notes",
                o.notes_draft.clone(),
            )
            .placeholder("Notes")
            .on_change(|app: &mut App, _, v| app.organizer.notes_draft = v)
            .on_submit(move |app: &mut App, _| save_item_notes(app, id))
            .build(cx)
            .w(0.0)
            .grow(1.0)
            .min_w(120.0),
        )
        .child(
            ui::button(cx, "organizer-notes-save", "Save notes", Kind::Quiet)
                .disabled(!notes_dirty)
                .on_press(move |app: &mut App, _| save_item_notes(app, id))
                .build(cx)
                .shrink(0.0),
        )
        .child(status_sel.shrink(0.0))
        .child(move_sel.shrink(0.0));

    let req_well = request_well(app, cx);
    let res_well = if o.inspector {
        inspector_well(app, cx, detail)
    } else {
        response_well(app, cx, detail)
    };

    let messages = if compact {
        col()
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(req_well.h(0.0).grow(1.0))
            .child(ui::divider(t))
            .child(res_well.h(0.0).grow(1.0))
    } else {
        row()
            .grow(1.0)
            .h(0.0)
            .w_full()
            .gap(tk.block)
            .child(req_well.w(0.0).grow(1.0).h_full())
            .child(res_well.w(0.0).grow(1.0).h_full())
    };

    col()
        .key("organizer-detail")
        .w_full()
        .h_full()
        .child(notes_row)
        .child(messages)
}

// ---- Root view ---------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`): Organizer is one view.
pub fn subtabs(_app: &App) -> Vec<super::SubTab> {
    Vec::new()
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(_app: &mut App, _index: usize) {}

/// The island header's actions (`panes::header_actions`): send the shown item to Repeater,
/// stash the newest exchange, read the collections again.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let has_detail = app.organizer.detail.is_some();
    vec![
        ui::chrome_button("organizer-send-repeater", "Send to Repeater", Builtin::Send)
            .disabled(!has_detail)
            .on_press(|s: &mut App, act| send_to_repeater(s, act))
            .build(cx)
            .tooltip("Send to Repeater"),
        ui::chrome_button(
            "organizer-stash-latest",
            "Stash latest exchange",
            Builtin::Download,
        )
        .on_press(|s: &mut App, _| stash_latest_traffic(s))
        .build(cx)
        .tooltip("Stash latest exchange"),
        ui::chrome_button("organizer-refresh", "Reload Organizer", Builtin::Refresh)
            .on_press(|s: &mut App, _| reload_all(s))
            .build(cx)
            .tooltip("Reload Organizer"),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Organizer);
    let compact = Size::of(width) == Size::Compact;
    let main_w = if compact {
        width
    } else {
        (width - SIDEBAR_W).max(260.0)
    };

    let split = ui::split(
        "organizer-split",
        "Resize items and detail",
        &app.organizer.split_ratio,
        (main_w, app.below_toolbar(cx, Pane::Organizer)),
    )
    .axis(ui::Axis::Vertical)
    .bounds(0.2, 0.8)
    .build(
        cx,
        items_table(app, cx, main_w),
        detail_region(app, cx, main_w),
        |s| &mut s.organizer.split_ratio,
    )
    .w_full()
    .grow(1.0)
    .h(0.0);
    let split = ContextMenu::new("organizer-menu", split)
        .items(message_menu(app, cx))
        .bind(&app.organizer.menu, |s: &mut App| &mut s.organizer.menu)
        .build(cx)
        .w_full()
        .grow(1.0)
        .h(0.0);

    let main_col = col()
        .key("organizer-main")
        .w(0.0)
        .grow(1.0)
        .h_full()
        .child(main_toolbar(app, cx, main_w))
        .child(split);

    if compact {
        col()
            .key("organizer-pane")
            .w_full()
            .h_full()
            .child(main_col.w_full())
    } else {
        row()
            .key("organizer-pane")
            .w_full()
            .h_full()
            .child(sidebar_view(app, cx))
            .child(main_col)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_pasted_url_keeps_its_scheme_and_a_bare_host_is_http() {
        let item = "http://old.test/a";
        let req = |host: &str| format!("GET /x?y=1 HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let (url, text) = editor::raw::request_for_url("https://a.test/x?y=1", None).unwrap();
        let pasted = url.split_once("://").map(|(s, _)| s);
        assert_eq!(draft_url(item, &text, pasted), "https://a.test/x?y=1");
        let (url, text) = editor::raw::request_for_url("shop.test/x?y=1", None).unwrap();
        let pasted = url.split_once("://").map(|(s, _)| s);
        assert_eq!(
            draft_url("https://old.test/", &text, pasted),
            "http://shop.test/x?y=1"
        );
        // An edit with nothing pasted goes to the item's scheme.
        assert_eq!(
            draft_url("https://old.test/", &req("b.test"), None),
            "https://b.test/x?y=1"
        );
    }

    #[test]
    fn render_works_once_and_needs_the_real_bytes_for_a_picture() {
        let png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0];
        let shown = editor::Rendered::of("image/png", b"[Binary body, 12 bytes]", None);
        assert!(matches!(shown, editor::Rendered::PictureMissing));
        let shown = editor::Rendered::of(
            "image/png",
            b"[Binary body, 12 bytes]",
            Some(("image/png".to_string(), png)),
        );
        assert!(matches!(shown, editor::Rendered::Picture(_)));
        let page = editor::Rendered::of("text/html", b"<title>Shop</title><p>Hi</p>", None);
        assert!(matches!(&page, editor::Rendered::Outline(text, _) if text.contains("Hi")));
    }

    #[test]
    fn reloading_the_shown_item_keeps_unsaved_notes() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "penta-weft-organizer-notes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let blobs = BlobStore::open(&dir).unwrap();
        let stash = |url: &str| {
            stash_into_store(
                &store,
                &blobs,
                StashInput {
                    collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
                    tool: "manual".to_string(),
                    method: "GET".to_string(),
                    url: url.to_string(),
                    request_raw: "GET / HTTP/1.1\nHost: a\n\n".to_string(),
                    response_raw: None,
                    source_traffic_id: None,
                },
            )
            .unwrap()
        };
        let a = stash("https://a.test/");
        let b = stash("https://b.test/");
        store
            .update_organizer_item(a.id, None, Some("stored"))
            .unwrap();

        let mut o = State::default();
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        assert_eq!(o.notes_draft, "stored");

        // Typing, then a status change reloads the same item: the typing stays.
        o.notes_draft = "unsaved".to_string();
        store
            .update_organizer_item(a.id, Some(OrganizerStatus::Done), None)
            .unwrap();
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        assert_eq!(o.notes_draft, "unsaved");
        assert_eq!(
            o.detail.as_ref().unwrap().item.status,
            OrganizerStatus::Done
        );

        // Notes changed in the store while the field was untouched: the stored notes show.
        o.notes_draft = "stored".to_string();
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        store
            .update_organizer_item(a.id, None, Some("changed elsewhere"))
            .unwrap();
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        assert_eq!(o.notes_draft, "changed elsewhere");

        // Another item shows its own notes.
        apply_detail(&mut o, load_item_detail(&store, &blobs, b.id).unwrap());
        assert_eq!(o.notes_draft, "");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_received_message_is_stashed_into_the_shown_collection_and_revealed() {
        let ws = tempfile::tempdir().unwrap();
        let mut app = App::new(ws.path(), true);
        let mut act = Act::default();
        app.organizer.collection_id = 7;
        let msg = Message {
            method: "POST".to_string(),
            url: "https://shop.test/api/cart".to_string(),
            host: "shop.test".to_string(),
            request: "POST /api/cart HTTP/1.1\nHost: shop.test\n\n{}".to_string(),
            response: Some("HTTP/1.1 201 Created\n\n".to_string()),
            record: Some(42),
            source: "Repeater".to_string(),
            ..Message::default()
        };
        receive(&mut app, &mut act, &msg);
        assert_eq!(app.shell.tabs[app.shell.active].focus, Pane::Organizer);

        let input = stash_input(app.organizer.collection_id, &msg);
        assert_eq!(input.collection_id, 7);
        assert_eq!(input.tool, "repeater");
        assert_eq!(input.source_traffic_id, Some(42));

        let store = WorkspaceStore::open_in_memory().unwrap();
        let blobs = BlobStore::open(ws.path().join("blobs")).unwrap();
        let item = stash_into_store(
            &store,
            &blobs,
            stash_input(ORGANIZER_DEFAULT_COLLECTION_ID, &msg),
        )
        .unwrap();
        assert_eq!(item.method, "POST");
        assert_eq!(item.url, msg.url);
        assert_eq!(item.status_code, Some(201));
        assert_eq!(item.source_traffic_id, Some(42));
    }

    #[test]
    fn response_status_parses_http_status_lines() {
        assert_eq!(
            response_status("HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n"),
            Some(302)
        );
        assert_eq!(response_status("HTTP/2 404\r\n\r\n"), Some(404));
        assert_eq!(response_status("HTTP/1.0 200 OK"), Some(200));
        assert_eq!(response_status(""), None);
        assert_eq!(response_status("garbage line"), None);
        assert_eq!(response_status("FTP/1.0 200 OK"), None);
    }

    #[test]
    fn splits_urls_and_sorts_items() {
        assert_eq!(
            split_item_url("https://shop.test:8443/api/cart?id=7"),
            ("shop.test:8443".to_string(), "/api/cart?id=7".to_string())
        );
        assert_eq!(
            split_item_url("http://example.com"),
            ("example.com".to_string(), "/".to_string())
        );

        let s1 = next_sort(OrganizerSort::default(), SortColumn::Time);
        assert!(!s1.descending);
        let s2 = next_sort(s1, SortColumn::Method);
        assert_eq!(s2.column, SortColumn::Method);
        assert!(!s2.descending);
    }

    #[test]
    fn collections_and_items_round_trip_with_blob_store() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "penta-weft-organizer-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let blobs = BlobStore::open(&dir).unwrap();

        let triage = store.create_organizer_collection("IDOR Triage").unwrap();
        assert_eq!(triage.name, "IDOR Triage");

        let stashed = stash_into_store(
            &store,
            &blobs,
            StashInput {
                collection_id: triage.id,
                tool: "repeater".to_string(),
                method: "GET".to_string(),
                url: "https://shop.test/api/orders/42".to_string(),
                request_raw: "GET /api/orders/42 HTTP/1.1\nHost: shop.test\n\n".to_string(),
                response_raw: Some(
                    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"owner\":\"bob\"}"
                        .to_string(),
                ),
                source_traffic_id: Some(9),
            },
        )
        .unwrap();
        assert_eq!(stashed.status, OrganizerStatus::New);
        assert_eq!(stashed.status_code, Some(200));

        let updated = store
            .update_organizer_item(
                stashed.id,
                Some(OrganizerStatus::InProgress),
                Some("Bob's order readable by Alice"),
            )
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, OrganizerStatus::InProgress);
        assert_eq!(updated.notes, "Bob's order readable by Alice");

        let detail = load_item_detail(&store, &blobs, stashed.id).unwrap();
        assert!(detail.request_raw.contains("/api/orders/42"));
        assert!(
            detail
                .response_raw
                .as_deref()
                .unwrap()
                .contains("\"owner\":\"bob\"")
        );

        let moved = store
            .move_organizer_items(&[stashed.id], ORGANIZER_DEFAULT_COLLECTION_ID)
            .unwrap();
        assert_eq!(moved, 1);

        let listed = store
            .list_organizer_items(
                &OrganizerFilter {
                    collection_id: Some(ORGANIZER_DEFAULT_COLLECTION_ID),
                    statuses: vec![OrganizerStatus::InProgress],
                    tools: Vec::new(),
                    text: "alice".to_string(),
                },
                100,
            )
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, stashed.id);

        assert!(
            store
                .rename_organizer_collection(triage.id, "Authz")
                .unwrap()
        );
        assert_eq!(store.delete_organizer_collection(triage.id).unwrap(), 0);
        assert_eq!(store.delete_organizer_items(&[stashed.id]).unwrap(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Organizer pane: stash request/response evidence into named collections, triage with statuses
//! and notes, inspect full raw messages from the blob store, copy messages, or send them to
//! Repeater.
//!
//! Workspace collections, notes, status triage, and BlobStore-backed item persistence.

mod dialogs;
mod notes;

use std::cmp::Ordering;
use std::fmt::Display;
use std::rc::Rc;

use domain::store::{
    NewOrganizerItem, ORGANIZER_DEFAULT_COLLECTION_ID, OrganizerCollection, OrganizerFilter,
    OrganizerItem, OrganizerStatus,
};
use domain::{BlobStore, HeaderList, TrafficTool, WorkspaceStore};
use weft::kit::{ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{
    Act, Builtin, ContextEvent, Cursor, Cx, El, SortOrder, TextAlign, col, icon, list, row,
};

use crate::App;
use crate::host::Host;
use crate::http_text::parse_request;
use crate::panes::message::{self, MenuKind, Message};
use crate::panes::{Pane, editor, repeater};
use ui::theme;
use ui::{self, FadeScroll, Kind, Tokens, form, grid, space};

/// Most items one listing returns (`organizer_cmds.rs`).
const ORGANIZER_LIST_LIMIT: usize = 5_000;
const MANUAL_PANEL_W: f32 = 520.0;
/// The narrowest detail whose heading holds the item's line and its controls side by side;
/// under it the controls take a row of their own.
const HEADING_ONE_ROW_W: f32 = 480.0;
const TOOLBAR: &str = "organizer-toolbar";
const NEW_BTN: &str = "organizer-new-collection-btn";
const EDIT_BTN: &str = "organizer-edit-collection-btn";

pub const ALL_STATUSES: [OrganizerStatus; 5] = [
    OrganizerStatus::New,
    OrganizerStatus::InProgress,
    OrganizerStatus::Postponed,
    OrganizerStatus::Done,
    OrganizerStatus::Ignored,
];

/// The key of what `status` is called.
pub fn status_key(status: OrganizerStatus) -> &'static str {
    match status {
        OrganizerStatus::New => "organizer.status.new",
        OrganizerStatus::InProgress => "organizer.status.in_progress",
        OrganizerStatus::Postponed => "organizer.status.postponed",
        OrganizerStatus::Done => "organizer.status.done",
        OrganizerStatus::Ignored => "organizer.status.ignored",
    }
}

/// The part of an element's key that names `status`.
fn status_slug(status: OrganizerStatus) -> &'static str {
    match status {
        OrganizerStatus::New => "new",
        OrganizerStatus::InProgress => "in-progress",
        OrganizerStatus::Postponed => "postponed",
        OrganizerStatus::Done => "done",
        OrganizerStatus::Ignored => "ignored",
    }
}

/// Why an item could not be read, changed or made: the pane's own reasons, or the store's
/// words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemError {
    Gone(i64),
    NoTraffic,
    Other(String),
}

impl From<String> for ItemError {
    fn from(why: String) -> Self {
        Self::Other(why)
    }
}

impl ItemError {
    fn say(&self, format: impl Fn(&str, &[(&str, &dyn Display)]) -> String) -> String {
        match self {
            Self::Gone(id) => format("organizer.error.gone", &[("id", id)]),
            Self::NoTraffic => format("organizer.error.no_traffic", &[]),
            Self::Other(why) => why.clone(),
        }
    }
}

/// Which listing of the pane failed, with the store's words.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ListError {
    Collections(String),
    Items(String),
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
        TrafficTool::Login => "login",
        TrafficTool::Script => "script",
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
            proxy::encoding::decode_http_body(Some(&enc), &raw, MAX_PICTURE_BYTES)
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
    // Pinned from writing the bodies until the item names them (see `domain::blobs::pin`).
    let pin = domain::blobs::pin();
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
) -> Result<OrganizerItemDetail, ItemError> {
    let item = store
        .organizer_item(id)
        .map_err(|e| e.to_string())?
        .ok_or(ItemError::Gone(id))?;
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
    ) -> impl Future<Output = Result<OrganizerItemDetail, ItemError>> + Send + 'static {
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
    ) -> impl Future<Output = Result<OrganizerItem, ItemError>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let list = store.list_traffic(1).map_err(|e| e.to_string())?;
                let Some(rec) = list.into_iter().next() else {
                    return Err(ItemError::NoTraffic);
                };
                let id = rec.id;
                let tool = tool_db_str(rec.tool).to_string();
                let method = rec.method.clone();
                let url = crate::host::record_url(&rec);
                let req_headers =
                    domain::HeaderList::from_json(&rec.request_headers_json).unwrap_or_default();
                let resp_headers =
                    domain::HeaderList::from_json(&rec.response_headers_json).unwrap_or_default();
                let req_body = rec
                    .request_blob_hash
                    .as_deref()
                    .and_then(|h| blobs.get(h).ok())
                    .map(|b| {
                        proxy::decode_body_for_text(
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
                        proxy::decode_body_for_text(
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
                .map_err(ItemError::Other)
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
    ) -> impl Future<Output = Result<OrganizerItem, ItemError>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .update_organizer_item(id, status, notes.as_deref())
                    .map_err(|e| e.to_string())?
                    .ok_or(ItemError::Gone(id))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Writes `text` as the note of item `id` unless a write numbered `seq` or later was
    /// stored for it already (`gate` holds the numbers, and is held while a write runs).
    /// Whether it was written: false too when the item is gone (it was deleted or cleared
    /// since the edit), which is nothing to report.
    pub fn organizer_write_notes(
        &self,
        id: i64,
        text: String,
        seq: u64,
        gate: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<i64, u64>>>,
    ) -> impl Future<Output = Result<bool, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let mut last = gate
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if last.get(&id).is_some_and(|l| *l >= seq) {
                    return Ok(false);
                }
                let found = store
                    .update_organizer_item(id, None, Some(&text))
                    .map_err(|e| e.to_string())?
                    .is_some();
                if found {
                    last.insert(id, seq);
                }
                Ok(found)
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
    /// The collections rail's width, as last dragged.
    rail: ui::SplitState,
    collections: Vec<OrganizerCollection>,
    collection_id: i64,
    items: Vec<OrganizerItem>,
    statuses: Vec<OrganizerStatus>,
    search: String,
    sort: OrganizerSort,
    selected_id: Option<i64>,
    detail: Option<OrganizerItemDetail>,
    /// The note area and its writes.
    notes: notes::Notes,
    /// The last listing of the shown collection failed: what the table says instead of rows.
    list_error: Option<ListError>,
    /// Item `id` could not be read.
    detail_error: Option<(i64, ItemError)>,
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
    /// The message pair's views, wrap and Inspectors.
    pub(crate) pair: editor::pair::State,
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
            rail: ui::SplitState::default(),
            collections: Vec::new(),
            collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
            items: Vec::new(),
            statuses: Vec::new(),
            search: String::new(),
            sort: OrganizerSort::default(),
            selected_id: None,
            detail: None,
            notes: notes::Notes::default(),
            list_error: None,
            detail_error: None,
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
            pair: editor::pair::State::default(),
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
    editor::pair::load_wrap(app, |s| &mut s.organizer.pair);
    reload_all(app);
}

/// Writes the note edits still inside their pause, now (`notes::flush_pending`): for a tab
/// closing, the app quitting and a workspace being left.
pub fn flush_pending(app: &mut App) {
    notes::flush_pending(app);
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
                app.organizer.list_error = None;
                let active = app.organizer.collection_id;
                if !cols.is_empty() && !cols.iter().any(|c| c.id == active) {
                    app.organizer.collection_id = ORGANIZER_DEFAULT_COLLECTION_ID;
                    reload_items(app);
                }
                app.organizer.collections = cols;
            }
            Err(e) => {
                app.organizer.list_error = Some(ListError::Collections(e));
                app.read_failed();
            }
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
                app.organizer.list_error = None;
                let sel = app.organizer.selected_id;
                app.organizer.items = items;
                if let Some(id) = sel {
                    if app.organizer.items.iter().any(|i| i.id == id) {
                        load_detail(app, id);
                    } else {
                        app.organizer.selected_id = None;
                        app.organizer.detail = None;
                        app.organizer.notes.draft.clear();
                    }
                }
            }
            Err(e) => {
                app.organizer.list_error = Some(ListError::Items(e));
                app.read_failed();
            }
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
            Ok(detail) => {
                apply_detail(&mut app.organizer, detail);
                // Edits to the item left behind are on their way to the store.
                notes::pump(app);
            }
            Err(e) => {
                app.organizer.detail = None;
                app.organizer.detail_error = Some((id, e));
                app.read_failed();
            }
        }
    });
}

/// Show a freshly loaded item. The notes field takes its note (`notes::show`), unless this
/// reloads the shown item (after a status change or a move) and the field holds unsaved edits.
fn apply_detail(o: &mut State, mut detail: OrganizerItemDetail) {
    notes::show(o, &detail.item);
    o.detail_error = None;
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
        None => app.toast(Tone::Warning, app.text("organizer.toast.bad_url")),
    }
}

fn set_highlight(app: &mut App, id: i64, color: &'static str) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.organizer_set_highlight(vec![id], color),
        |app, _, result| match result {
            Ok(_) => reload_items(app),
            Err(e) => {
                let words = app.format("organizer.toast.highlight_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

fn select_collection(app: &mut App, id: i64) {
    notes::flush(app);
    let o = &mut app.organizer;
    o.collection_id = id;
    o.selected_id = None;
    o.detail = None;
    o.notes.draft.clear();
    o.renaming = None;
    o.confirming = None;
    o.open_select = None;
    reload_items(app);
}

fn select_item(app: &mut App, id: i64) {
    notes::flush(app);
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
                app.organizer.panel = None;
                let words = app.format("organizer.toast.created", &[("name", &created.name)]);
                app.toast(Tone::Success, words);
                app.organizer.collection_id = created.id;
                app.organizer.selected_id = None;
                app.organizer.detail = None;
                reload_all(app);
            }
            Err(e) => {
                let words = app.format("organizer.toast.create_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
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
    app.organizer.panel = None;
    app.spawn(
        host.organizer_rename_collection(id, name),
        |app, _, result| match result {
            Ok(_) => {
                app.toast(Tone::Success, app.text("organizer.toast.renamed"));
                reload_collections(app);
            }
            Err(e) => {
                let words = app.format("organizer.toast.rename_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

fn clear_collection(app: &mut App) {
    let id = app.organizer.collection_id;
    let name = app
        .organizer
        .current_collection()
        .map(|c| c.name.clone())
        .unwrap_or_else(|| app.text("organizer.collection_fallback"));
    let Some(host) = app.host.clone() else { return };
    app.organizer.confirming = None;
    app.organizer.panel = None;
    app.organizer.selected_id = None;
    app.organizer.detail = None;
    app.organizer.notes.draft.clear();
    app.spawn(
        host.organizer_clear_collection(id),
        move |app, _, result| match result {
            Ok(n) => {
                let note = app.text("settings.backups.keep_note");
                let words = app.plural(
                    "organizer.toast.cleared",
                    n as f64,
                    &[("n", &n), ("name", &name), ("note", &note)],
                );
                app.toast(Tone::Neutral, words);
                reload_all(app);
            }
            Err(e) => {
                let words = app.format("organizer.toast.clear_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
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
        .unwrap_or_else(|| app.text("organizer.collection_fallback"));
    notes::flush(app);
    let Some(host) = app.host.clone() else { return };
    app.organizer.confirming = None;
    app.organizer.panel = None;
    app.organizer.collection_id = ORGANIZER_DEFAULT_COLLECTION_ID;
    app.organizer.selected_id = None;
    app.organizer.detail = None;
    app.spawn(
        host.organizer_delete_collection(id),
        move |app, _, result| match result {
            Ok(moved) => {
                let words = app.plural(
                    "organizer.toast.deleted",
                    moved as f64,
                    &[("n", &moved), ("name", &name)],
                );
                app.toast(Tone::Neutral, words);
                reload_all(app);
            }
            Err(e) => {
                let words = app.format("organizer.toast.delete_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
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
                let words = app.format(
                    "organizer.toast.stashed_latest",
                    &[
                        ("method", &item.method),
                        ("url", &item.url),
                        ("id", &item.id),
                    ],
                );
                app.toast(Tone::Success, words);
                app.organizer.selected_id = Some(item.id);
                reload_all(app);
            }
            Err(e) => {
                let words = e.say(|key, args| app.format(key, args));
                app.toast(Tone::Warning, words);
            }
        },
    );
}

fn submit_manual_stash(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let o = &app.organizer;
    let url = o.manual_url.trim().to_string();
    let req = o.manual_request.clone();
    if url.is_empty() || req.trim().is_empty() {
        app.toast(Tone::Warning, app.text("organizer.toast.need_url"));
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
            let words = app.format("organizer.toast.stashed_manual", &[("id", &item.id)]);
            app.toast(Tone::Success, words);
            reload_all(app);
        }
        Err(e) => {
            let words = app.format("organizer.toast.stash_failed", &[("error", &e)]);
            app.toast(Tone::Danger, words);
        }
    });
}

fn update_item_status(app: &mut App, id: i64, status: OrganizerStatus) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.organizer_update_item(id, Some(status), None),
        |app, _, result| match result {
            Ok(_) => reload_items(app),
            Err(e) => {
                let why = e.say(|key, args| app.format(key, args));
                let words = app.format("organizer.toast.status_failed", &[("error", &why)]);
                app.toast(Tone::Danger, words);
            }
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
        .unwrap_or_else(|| app.text("organizer.collection_fallback"));
    app.spawn(
        host.organizer_move_items(vec![id], target_col_id),
        move |app, _, result| match result {
            Ok(_) => {
                let words = app.format("organizer.toast.moved", &[("name", &target_name)]);
                app.toast(Tone::Success, words);
                reload_all(app);
            }
            Err(e) => {
                let words = app.format("organizer.toast.move_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

fn delete_item(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.organizer.selected_id = None;
    app.organizer.detail = None;
    app.organizer.notes.draft.clear();
    app.spawn(
        host.organizer_delete_items(vec![id]),
        |app, _, result| match result {
            Ok(_) => {
                let note = app.text("settings.backups.keep_note");
                let words = app.format("organizer.toast.item_deleted", &[("note", &note)]);
                app.toast(Tone::Neutral, words);
                reload_all(app);
            }
            Err(e) => {
                let words = app.format("organizer.toast.delete_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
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
            let words = app.format(
                "organizer.toast.received",
                &[("method", &item.method), ("url", &item.url)],
            );
            app.toast(Tone::Success, words);
            app.organizer.selected_id = Some(item.id);
            reload_all(app);
        }
        Err(e) => {
            let words = app.format("organizer.toast.stash_failed", &[("error", &e)]);
            app.toast(Tone::Danger, words);
        }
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
            cx.text(if has_notes {
                "organizer.menu.edit_note"
            } else {
                "organizer.menu.add_note"
            }),
            move |s: &mut App, act| {
                if s.organizer.selected_id != Some(id) {
                    select_item(s, id);
                }
                act.focus("organizer-notes-input:area");
            },
        )
        .delete(cx.text("organizer.delete_item"), move |s: &mut App, _| {
            delete_item(s, id)
        });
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

// ---- Collections -------------------------------------------------------------------------

/// The rail of collections: its title with New and Edit, then each with its item count.
fn collections_rail(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let o = &app.organizer;

    let new_btn = ui::icon_button(
        cx,
        NEW_BTN,
        cx.text("organizer.new_collection"),
        Builtin::Plus,
    )
    .on_press(|s: &mut App, _| set_panel(s, Panel::NewCollection, true))
    .build(cx);
    let edit_btn = ui::icon_button(
        cx,
        EDIT_BTN,
        cx.text("organizer.edit_collection"),
        Builtin::Sliders,
    )
    .disabled(o.current_collection().is_none())
    .on_press(|s: &mut App, _| set_panel(s, Panel::EditCollection, true))
    .build(cx);

    let note = if !o.loaded && app.host.is_some() {
        Some((cx.text("organizer.rail.loading"), t.colors.text_muted))
    } else if o.collections.is_empty() && o.list_error.is_some() {
        Some((cx.text("organizer.rail.failed"), t.colors.danger))
    } else {
        None
    };
    let rows = o.collections.iter().map(|c| {
        let id = c.id;
        ui::rail_row(format!("organizer-col-{id}"), c.name.clone())
            .trail(
                ui::text::figure(t, c.item_count.to_string())
                    .color(t.colors.text_muted)
                    .shrink(0.0),
            )
            .selected(id == o.collection_id)
            .on_press(move |app: &mut App, _| select_collection(app, id))
    });

    col()
        .key("organizer-sidebar")
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "organizer-collections-head",
            cx.text("organizer.collections"),
            [new_btn, edit_btn],
        ))
        .children(note.map(|(words, color)| {
            ui::text::label(t, words)
                .color(color)
                .pad_xy(tk.inset, space::XS)
        }))
        .child(ui::rail_list(
            cx,
            "organizer-collections",
            cx.text("organizer.collections"),
            rows,
        ))
}

// ---- Toolbar & panels --------------------------------------------------------------------

/// Whether a search or a status filter is narrowing the list.
fn filtering(o: &State) -> bool {
    !o.search.trim().is_empty() || !o.statuses.is_empty()
}

/// The island header's tools: search, count, filter and table settings while there is
/// something to narrow, Send to Repeater and Reload, More, and Stash latest exchange.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let o = &app.organizer;
    let filter = (o.panel == Some(Panel::Filter)).then(|| {
        let mut opts = ui::option_list("organizer-status", cx.text("organizer.item_status"));
        for st in ALL_STATUSES {
            opts = opts.option(
                format!("organizer-status-{}", status_slug(st)),
                cx.text(status_key(st)),
                "",
                o.statuses.contains(&st),
            );
        }
        ui::popover_panel(
            "organizer-filter-panel",
            "organizer-filter",
            cx.text("ui.filter"),
        )
        .child(
            opts.on_toggle(|s: &mut App, _, i, _| {
                if let Some(&st) = ALL_STATUSES.get(i) {
                    toggle_status(s, st);
                }
            })
            .on_all(|s: &mut App, _, all| {
                s.organizer.statuses = if all {
                    ALL_STATUSES.to_vec()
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
                title: cx.text(c.title),
                shown: !o.hidden_cols.contains(&c.id),
            })
            .collect();
        ui::popover_panel(
            "organizer-columns-panel",
            "organizer-columns",
            cx.text("ui.table_settings"),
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
    let mut tools = ui::header_tools(TOOLBAR)
        .tool(
            "organizer-send-repeater",
            cx.text("organizer.send_repeater"),
            Builtin::Send,
            selected.is_none(),
            send_to_repeater,
        )
        .tool(
            "organizer-refresh",
            cx.text("organizer.reload"),
            Builtin::Refresh,
            false,
            |s, _| s.refreshing(reload_all),
        )
        .more(
            MenuOption::new(cx.text("organizer.manual_more"))
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| set_panel(s, Panel::Manual, true)),
        )
        .more(
            MenuOption::new(cx.text("organizer.delete_item"))
                .icon(Builtin::Trash)
                .disabled(selected.is_none())
                .on_press(move |s: &mut App, _| {
                    if let Some(id) = selected {
                        delete_item(s, id);
                    }
                }),
        );
    // Nothing listed: no search, count or filter over the empty state, which holds the
    // primary.
    if !o.items.is_empty() || filtering(o) {
        tools = tools.primary(
            "organizer-stash-latest",
            cx.text("organizer.stash_latest"),
            Some(Builtin::Download),
            false,
            |s, _| stash_latest_traffic(s),
        );
        tools = tools
            .search(
                "organizer-search",
                cx.text("organizer.search"),
                &o.search,
                |app: &mut App, v| {
                    app.organizer.search = v;
                    reload_items(app);
                },
            )
            .filter(
                "organizer-filter",
                o.statuses.len(),
                |s, on| set_panel(s, Panel::Filter, on),
                filter,
            )
            .table_settings(
                "organizer-columns",
                |s, on| set_panel(s, Panel::Columns, on),
                columns,
            );
        if !o.items.is_empty() {
            tools = tools.count(cx.plural(
                "organizer.items",
                o.items.len() as f64,
                &[("n", &o.items.len())],
            ));
        }
    }
    tools
}

fn manual_stash_panel(app: &App, cx: &Cx, anchor: &str) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let o = &app.organizer;
    ui::popover_panel(
        "organizer-manual-panel",
        anchor,
        cx.text("organizer.manual.title"),
    )
    .width(MANUAL_PANEL_W)
    .child(
        row()
            .w_full()
            .gap(tk.gap)
            .child(form::field(
                cx,
                "organizer-manual-method-field",
                cx.text("ui.method"),
                ui::field(
                    cx,
                    "organizer-manual-method",
                    cx.text("ui.method"),
                    o.manual_method.clone(),
                )
                .placeholder("GET")
                .on_change(|app: &mut App, _, v| app.organizer.manual_method = v)
                .build(cx)
                .w(form::Width::Short.min()),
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
            cx.text("organizer.manual.request"),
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
        cx.text("organizer.manual.response"),
        ui::text_area(
            "organizer-manual-res",
            cx.text("organizer.manual.response_name"),
            o.manual_response.clone(),
        )
        .placeholder("HTTP/1.1 200 OK\n\n")
        .mono()
        .height(112.0)
        .on_change(|app: &mut App, _, v| app.organizer.manual_response = v)
        .build(cx),
    ))
    .primary(
        "organizer-manual-save",
        cx.text("organizer.manual.stash"),
        |app: &mut App, _| submit_manual_stash(app),
    )
    .on_close(|s: &mut App, _| s.organizer.panel = None)
    .build(cx)
}

// ---- Items table -------------------------------------------------------------------------

struct OrgCol {
    id: &'static str,
    /// The key of the column's title.
    title: &'static str,
    width: f32,
    sort: SortColumn,
    numeric: bool,
    keep: u8,
}

const ORG_COLS: [OrgCol; 9] = [
    OrgCol {
        id: "time",
        title: "organizer.col.time",
        width: 84.0,
        sort: SortColumn::Time,
        numeric: false,
        keep: 2,
    },
    OrgCol {
        id: "tool",
        title: "organizer.col.tool",
        width: 76.0,
        sort: SortColumn::Tool,
        numeric: false,
        keep: 3,
    },
    OrgCol {
        id: "method",
        title: "ui.method",
        width: 72.0,
        sort: SortColumn::Method,
        numeric: false,
        keep: 8,
    },
    OrgCol {
        id: "host",
        title: "ui.host",
        width: 140.0,
        sort: SortColumn::Host,
        numeric: false,
        keep: 6,
    },
    OrgCol {
        id: "path",
        title: "ui.path",
        width: 180.0,
        sort: SortColumn::Path,
        numeric: false,
        keep: 9,
    },
    OrgCol {
        id: "status_code",
        title: "organizer.col.status",
        width: 68.0,
        sort: SortColumn::StatusCode,
        numeric: true,
        keep: 7,
    },
    OrgCol {
        id: "length",
        title: "organizer.col.length",
        width: 68.0,
        sort: SortColumn::Length,
        numeric: true,
        keep: 1,
    },
    OrgCol {
        id: "status",
        title: "organizer.item_status",
        width: 104.0,
        sort: SortColumn::Status,
        numeric: false,
        keep: 5,
    },
    OrgCol {
        id: "notes",
        title: "organizer.notes.title",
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
        return ui::part("organizer-table-region")
            .body([ui::empty_state(
                cx,
                "organizer-items-loading",
                cx.text("organizer.table.loading"),
                None,
                None,
            )])
            .build(t);
    }
    if let Some(failed) = &o.list_error {
        let message = match failed {
            ListError::Collections(e) => cx.format("organizer.error.collections", &[("error", e)]),
            ListError::Items(e) => cx.format("organizer.error.items", &[("error", e)]),
        };
        return ui::part("organizer-table-region")
            .body([ui::error_state(
                cx,
                "organizer-items-error",
                &message,
                |s: &mut App, _| reload_all(s),
            )])
            .build(t);
    }
    if sorted.is_empty() {
        let empty = if filtering(o) {
            let clear = ui::button(
                cx,
                "organizer-items-clear",
                cx.text("ui.clear"),
                Kind::Quiet,
            )
            .on_press(|s: &mut App, _| {
                s.organizer.search.clear();
                s.organizer.statuses.clear();
                reload_items(s);
            })
            .build(cx);
            ui::empty_scene(
                cx,
                "organizer-items-empty",
                ui::Art::NoResults,
                cx.text("organizer.table.no_match"),
                Some(cx.text("organizer.table.no_match_help")),
                Some(clear),
            )
        } else {
            let stash = ui::button(
                cx,
                "organizer-stash-latest",
                cx.text("organizer.stash_latest"),
                Kind::Primary,
            )
            .on_press(|s: &mut App, _| stash_latest_traffic(s))
            .build(cx);
            ui::empty_state(
                cx,
                "organizer-items-empty",
                cx.text("organizer.table.empty"),
                Some(cx.text("organizer.table.empty_help")),
                Some(stash),
            )
        };
        return ui::part("organizer-table-region").body([empty]).build(t);
    }

    let cols: Rc<[(usize, f32)]> = Rc::from(fit_cols(width.max(260.0), &o.hidden_cols));
    let min_w: f32 = cols.iter().map(|(_, w)| *w).sum();
    let ink = grid::Ink::of(t);
    let selected_id = o.selected_id;

    let mut head_cells = Vec::with_capacity(cols.len());
    for (d, &(ci, w)) in cols.iter().enumerate() {
        let c = &ORG_COLS[ci];
        let active = o.sort.column == c.sort;
        let sort_col = c.sort;
        let mut cell = grid::header_cell(&ink, d, w, cx.text(c.title), c.numeric)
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
        head_cells.push(cell);
    }
    let head = grid::head_row(&ink, min_w, head_cells);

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
                    "time" => Some(grid::data(
                        &ink,
                        ui::clock_or(item.created_ms, "—"),
                        ink.muted,
                    )),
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
                        cx.text(status_key(item.status)),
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

    ui::part("organizer-table-region")
        .body([
            head.shrink(0.0),
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "organizer-table-scroll", ui::Surface::Island)
                .child(rows_list.w_full()),
        ])
        .build(cx.theme())
}

// ---- Detail view -------------------------------------------------------------------------

/// The request view's text area key (its field is `<key>:area`).
const REQ_AREA: &str = "organizer-request-edit";
const REQ_MENU: &str = "organizer-req-edit-menu";

/// The request half: the raw request, editable (not saved: see `State::request_draft`), its
/// Edit menu (Convert selection, Change request method, Change body encoding, Paste URL as
/// request) and Revert in the header, and the paste popover over it. Its Headers view is the
/// Inspector, editing the same request.
fn request_half<'a>(app: &App, cx: &Cx, text: &'a str, scope: &'a str) -> editor::pair::Half<'a> {
    let o = &app.organizer;
    let edited = o.request_draft.is_some();
    let apply: editor::OnText = std::sync::Arc::new(|s: &mut App, _, t| set_request_draft(s, t));
    let shown = o.selected_id;
    let current: editor::decoded::Current = std::sync::Arc::new(move |app: &App| {
        shown_request(&app.organizer).filter(|_| app.organizer.selected_id == shown)
    });
    let items = editor::edit_menu(
        cx,
        text,
        &format!("{REQ_AREA}:area"),
        (&apply, &current),
        Some(|s: &mut App, _| s.organizer.paste_url = Some(String::new())),
    );
    let revert = edited.then(|| {
        ui::button(
            cx,
            "organizer-req-revert",
            cx.text("ui.revert"),
            Kind::Ghost,
        )
        .on_press(|s: &mut App, _| {
            s.organizer.request_draft = None;
            s.organizer.paste_scheme = None;
            s.organizer.paste_url = None;
        })
        .build(cx)
        .tooltip(cx.text("organizer.detail.revert_tip"))
    });
    let paste = o.paste_url.as_ref().map(|typed| {
        ui::popover_panel(
            "organizer-paste-url",
            REQ_MENU,
            cx.text("organizer.detail.paste_url"),
        )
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
                cx.text("organizer.detail.use_request"),
                Kind::Primary,
            )
            .disabled(typed.trim().is_empty())
            .on_press(|s: &mut App, _| paste_url_as_request(s))
            .build(cx),
        )
        .on_close(|s: &mut App, _| s.organizer.paste_url = None)
        .build(cx)
    });
    editor::pair::Half::edit(
        text,
        scope,
        |s: &mut App, _, t| set_request_draft(s, t),
        |app: &App| {
            shown_request(&app.organizer)
                .unwrap_or_default()
                .to_string()
        },
    )
    .title(if edited {
        cx.text("organizer.detail.request_edited")
    } else {
        "Request"
    })
    .actions(
        revert
            .into_iter()
            .chain([editor::edit_dropdown(app, cx, REQ_MENU, items)]),
    )
    .overlay(paste)
}

/// The response half: the stashed response, read-only (it is evidence), with its rendered view
/// (a picture, an HTML outline) as the fifth segment.
fn response_half<'a>(
    app: &App,
    cx: &'a Cx,
    detail: &'a OrganizerItemDetail,
) -> editor::pair::Half<'a> {
    let Some(resp) = detail.response_raw.as_deref().filter(|r| !r.is_empty()) else {
        return editor::pair::Half::empty(cx.text("organizer.detail.no_response"));
    };
    let id = detail.item.id;
    let half = editor::pair::Half::text(resp, move |app: &App| {
        app.organizer
            .detail
            .as_ref()
            .filter(|d| d.item.id == id)
            .and_then(|d| d.response_raw.clone())
            .unwrap_or_default()
    });
    let o = &app.organizer;
    half.render(match o.rendered.as_ref().filter(|(rid, _)| *rid == id) {
        Some((_, rendered)) => editor::render_view(cx, "organizer-res-render", rendered),
        None => ui::loading_state(
            cx,
            "organizer-res-render",
            cx.text("organizer.detail.reading"),
        ),
    })
}

fn open_detail_menu(app: &mut App, at: weft::Point) {
    open_menu(app, MenuTarget::Detail, at);
}

fn detail_region(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let o = &app.organizer;

    let Some(detail) = o
        .detail
        .as_ref()
        .filter(|d| Some(d.item.id) == o.selected_id)
    else {
        let body = match (o.selected_id, &o.detail_error) {
            (Some(id), Some((failed, why))) if id == *failed => ui::error_state(
                cx,
                "organizer-detail-error",
                &why.say(|key, args| cx.format(key, args)),
                move |s: &mut App, _| load_detail(s, id),
            ),
            _ => ui::loading_state(
                cx,
                "organizer-detail-loading",
                cx.text("organizer.detail.loading"),
            ),
        };
        return ui::part("organizer-detail").body([body]).build(t);
    };

    let item = &detail.item;
    let id = item.id;

    let status_idx = ALL_STATUSES.iter().position(|s| *s == item.status);
    let status_sel = ui::select("organizer-detail-status", cx.text("organizer.item_status"))
        .options(ALL_STATUSES.iter().map(|s| cx.text(status_key(*s))))
        .selected(status_idx)
        .open(o.open_select == Some(OpenSelect::ItemStatus))
        .on_open(|app: &mut App, open| {
            app.organizer.open_select = open.then_some(OpenSelect::ItemStatus);
        })
        .on_choose(move |app: &mut App, idx| {
            if let Some(&st) = ALL_STATUSES.get(idx) {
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
    let move_sel = ui::select("organizer-detail-move", cx.text("organizer.collection"))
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

    let (host, path) = split_item_url(&item.url);
    let title = format!("{} {host}{path}", item.method);

    let text = shown_request(o).unwrap_or_default();
    let scope = id.to_string();
    let messages = editor::pair::Pair::new("organizer", &o.pair, |s| &mut s.organizer.pair)
        .width(width)
        .request(request_half(app, cx, text, &scope).on_menu(open_detail_menu))
        .response(response_half(app, cx, detail).on_menu(open_detail_menu))
        .build(app, cx)
        .grow(1.0)
        .h(0.0);

    // The item's own line is a heading on the island, not a strip: the request and the
    // response under it have the strips.
    let controls = [notes::toggle(app, cx, item), status_sel, move_sel];
    let heading = if width < HEADING_ONE_ROW_W {
        let tk = Tokens::of(t);
        col()
            .w_full()
            .shrink(0.0)
            .child(ui::heading_bar(t, "organizer-detail-strip", &title, []))
            .child(
                row()
                    .key("organizer-detail-controls")
                    .w_full()
                    .gap(tk.gap)
                    .pad_xy(tk.inset, space::XS)
                    .children(controls),
            )
    } else {
        ui::heading_bar(t, "organizer-detail-strip", &title, controls)
    };
    ui::part("organizer-detail")
        .bar(heading)
        .body([if o.notes.open {
            // In a low window the detail scrolls: the messages keep a readable height over the
            // note area instead of giving it theirs.
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "organizer-detail-scroll", ui::Surface::Island)
                .child(messages.min_h(editor::pair::MIN_H))
                .child(notes::area(app, cx, item))
        } else {
            messages
        }])
        .build(t)
}

// ---- Root view ---------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`): Organizer is one view.
pub fn subtabs(_app: &App) -> Vec<ui::SubTab> {
    Vec::new()
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(_app: &mut App, _index: usize) {}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let o = &app.organizer;
    let split = ui::master_detail(
        "organizer-master",
        cx.text("organizer.split.rail"),
        &o.rail,
        app.body_box(cx, Pane::Organizer),
    );
    let (main_w, main_h) = split.layout().second;
    let table = items_table(app, cx, main_w);
    // The detail opens under the table once a row is chosen; until then the table has it all.
    // The menu hangs on the table: around the detail it would take its fields' own menus.
    let table = ContextMenu::new("organizer-menu", table)
        .items(message_menu(app, cx))
        .bind(&app.organizer.menu, |s: &mut App| &mut s.organizer.menu)
        .build(cx);
    let main = if o.selected_id.is_none() {
        table.w_full().h_full()
    } else {
        ui::split(
            "organizer-split",
            cx.text("organizer.split.detail"),
            &o.split_ratio,
            (main_w, main_h),
        )
        .axis(ui::Axis::Vertical)
        .bounds(0.2, 0.8)
        .build(cx, table, detail_region(app, cx, main_w), |s| {
            &mut s.organizer.split_ratio
        })
        .w_full()
        .h_full()
    };
    let main = col().key("organizer-main").w_full().h_full().child(main);
    let body = split.build(cx, collections_rail(app, cx), main, |s| {
        &mut s.organizer.rail
    });
    let mut pane = col()
        .key("organizer-pane")
        .w_full()
        .h_full()
        .child(body)
        .children(dialogs::open(&app.organizer, cx));
    // Panels opened from More hang under its button.
    if o.panel == Some(Panel::Manual) {
        pane = pane.child(manual_stash_panel(app, cx, &format!("{TOOLBAR}-more")));
    }
    pane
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
        assert_eq!(o.notes.draft, "stored");

        // Typing, then a status change reloads the same item: the typing stays.
        o.notes.draft = "unsaved".to_string();
        store
            .update_organizer_item(a.id, Some(OrganizerStatus::Done), None)
            .unwrap();
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        assert_eq!(o.notes.draft, "unsaved");
        assert_eq!(
            o.detail.as_ref().unwrap().item.status,
            OrganizerStatus::Done
        );

        // Notes changed in the store while the field was untouched: the stored notes show.
        o.notes.draft = "stored".to_string();
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        store
            .update_organizer_item(a.id, None, Some("changed elsewhere"))
            .unwrap();
        apply_detail(&mut o, load_item_detail(&store, &blobs, a.id).unwrap());
        assert_eq!(o.notes.draft, "changed elsewhere");

        // Another item shows its own notes.
        apply_detail(&mut o, load_item_detail(&store, &blobs, b.id).unwrap());
        assert_eq!(o.notes.draft, "");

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
        assert_eq!(
            app.shell.tabs[app.shell.active].focus,
            Pane::Organizer.into()
        );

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

    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn a_stashed_requests_token_is_edited_in_its_draft() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let app = App::new(&dir, true);
        let host = app.host.clone().unwrap();
        let token =
            proxy::decoder_crypto::jwt_sign(r#"{"alg":"HS256"}"#, r#"{"a":1}"#, "k").unwrap();
        let request = format!("GET /a HTTP/1.1\r\nHost: a.test\r\nX-T: {token}\r\n\r\n");
        let input = StashInput {
            collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
            tool: "Proxy".into(),
            method: "GET".into(),
            url: "http://a.test/a".into(),
            request_raw: request,
            response_raw: None,
            source_traffic_id: None,
        };
        let item = stash_into_store(&host.store, &host.blobs, input).unwrap();
        let mut rt = weft::Runtime::new(app, crate::view, (1400.0, 900.0), 1.0, false);
        crate::setup(&mut rt, true);
        rt.update(|app, act| app.open_in_new_tab(act, Pane::Organizer));
        rt.run_proxied();
        rt.update(|app, _| app.organizer.pair.request = editor::view::Mode::Raw);
        rt.update(|app, _| select_item(app, item.id));
        rt.run_proxied();
        rt.advance(0.1);
        let field = rt.rect_of(&format!("{REQ_AREA}:area")).expect("the field");
        rt.context_click(field.x + 20.0, field.y + 10.0);
        rt.advance(0.1);
        // The message menu takes nothing from the field.
        assert!(!rt.state().organizer.menu.is_open());
        rt.key_down(&weft::KeyEvent::new("Escape"));
        rt.update(|app, _| app.organizer.pair.request = editor::view::Mode::Headers);
        rt.advance(0.1);
        assert!(rt.press_key("organizer-request-inspector-jwt-none"));
        rt.advance(0.1);
        let draft = shown_request(&rt.state().organizer).unwrap();
        assert!(
            !draft.contains(&token) && draft.contains("X-T: ey"),
            "{draft}"
        );
    }
}

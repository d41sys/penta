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
use penta_core::{BlobStore, TrafficTool, WorkspaceStore};
use weft::kit::{MenuOption, Textarea, Tone};
use weft::{
    Act, Align, Builtin, Cursor, Cx, El, Role, SortOrder, TextAlign, Theme, col, el, icon, list,
    row,
};

use crate::App;
use crate::host::Host;
use crate::http_text::parse_request;
use crate::panes::{Pane, repeater};
use crate::theme;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space};

/// Most items one listing returns (`organizer_cmds.rs`).
const ORGANIZER_LIST_LIMIT: usize = 5_000;
const SIDEBAR_W: f32 = 224.0;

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
}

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
    let request_blob_hash = blobs
        .put(input.request_raw.as_bytes())
        .map_err(|e| e.to_string())?;
    let response_blob_hash = input
        .response_raw
        .as_deref()
        .map(|raw| blobs.put(raw.as_bytes()))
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
    Ok(OrganizerItemDetail {
        item,
        request_raw,
        response_raw,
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
    show_manual_stash: bool,
    manual_method: String,
    manual_url: String,
    manual_request: String,
    manual_response: String,
    loaded: bool,
    /// Bumped by each item listing; a listing that answers after a newer one was asked for
    /// (a search typed on) is dropped.
    items_query: u64,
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
            show_manual_stash: false,
            manual_method: "GET".to_string(),
            manual_url: "https://example.com/".to_string(),
            manual_request: "GET / HTTP/1.1\nHost: example.com\n\n".to_string(),
            manual_response: String::new(),
            loaded: false,
            items_query: 0,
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
fn apply_detail(o: &mut State, detail: OrganizerItemDetail) {
    let unsaved = o
        .detail
        .as_ref()
        .is_some_and(|d| d.item.id == detail.item.id && d.item.notes != o.notes_draft);
    if !unsaved {
        o.notes_draft.clone_from(&detail.item.notes);
    }
    o.detail = Some(detail);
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
            app.organizer.show_manual_stash = false;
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
    let Some(detail) = app.organizer.detail.clone() else {
        return;
    };
    let body = parse_request(&detail.request_raw)
        .map(|r| r.body.into_bytes())
        .unwrap_or_default();
    repeater::load_request(app, act, &detail.item.url, detail.request_raw, body);
}

// ---- Sizing helpers ----------------------------------------------------------------------

fn words_w(t: &Theme, words: &str) -> f32 {
    ui::text_w(Tokens::of(t).text.body.size, words)
}

fn control_w(t: &Theme, words: &str, has_icon: bool) -> f32 {
    let tk = Tokens::of(t);
    words_w(t, words) + 2.0 * tk.block + if has_icon { tk.icon + tk.gap } else { 0.0 }
}

// ---- Left sidebar ------------------------------------------------------------------------

fn sidebar_view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let o = &app.organizer;
    let current = o.current_collection();
    let is_default = o.collection_id == ORGANIZER_DEFAULT_COLLECTION_ID;
    let can_add = !o.new_collection_name.trim().is_empty();

    let add_w = control_w(t, "Add", false);
    let input_w = (SIDEBAR_W - 2.0 * tk.inset - add_w - tk.gap).max(80.0);

    let create_row = row()
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "organizer-new-collection",
                "New collection name",
                o.new_collection_name.clone(),
            )
            .placeholder("New collection")
            .on_change(|app: &mut App, _, v| app.organizer.new_collection_name = v)
            .on_submit(|app: &mut App, _| create_collection(app))
            .build(cx)
            .w(input_w),
        )
        .child(
            ui::button(cx, "organizer-add-collection", "Add", Kind::Quiet)
                .disabled(!can_add)
                .on_press(|app: &mut App, _| create_collection(app))
                .build(cx)
                .shrink(0.0),
        );

    let mut list_col = col()
        .key("organizer-collections")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();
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
            .child(ui::tag(cx, c.item_count.to_string(), Tone::Neutral).shrink(0.0));
        if active {
            item = item.fill(ui::color::selection(t));
        }
        list_col = list_col.child(item);
    }

    let mut actions_col = col()
        .key("organizer-col-actions")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap);
    if let Some(cur) = current {
        if let Some(draft) = &o.renaming {
            let save_w = control_w(t, "Save", false);
            let rename_w = (SIDEBAR_W - 2.0 * tk.inset - save_w - tk.gap).max(72.0);
            actions_col = actions_col.child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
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
                        .w(rename_w),
                    )
                    .child(
                        ui::button(cx, "organizer-rename-save", "Save", Kind::Primary)
                            .disabled(draft.trim().is_empty())
                            .on_press(|app: &mut App, _| save_rename(app))
                            .build(cx)
                            .shrink(0.0),
                    ),
            );
        } else {
            let cur_name = cur.name.clone();
            actions_col = actions_col.child(
                ui::button(cx, "organizer-rename-btn", "Rename", Kind::Quiet)
                    .on_press(move |app: &mut App, _| {
                        app.organizer.renaming = Some(cur_name.clone());
                        app.organizer.confirming = None;
                    })
                    .build(cx)
                    .w_full(),
            );
        }

        let clear_label = if o.confirming == Some(ConfirmAction::Clear) {
            format!("Delete all {} items?", cur.item_count)
        } else {
            "Clear collection".to_string()
        };
        actions_col = actions_col.child(
            ui::button(cx, "organizer-clear-col", &clear_label, Kind::Danger)
                .disabled(cur.item_count == 0)
                .on_press(|app: &mut App, _| {
                    if app.organizer.confirming == Some(ConfirmAction::Clear) {
                        clear_collection(app);
                    } else {
                        app.organizer.confirming = Some(ConfirmAction::Clear);
                    }
                })
                .build(cx)
                .w_full(),
        );

        if !is_default {
            let del_label = if o.confirming == Some(ConfirmAction::Delete) {
                "Confirm delete"
            } else {
                "Delete collection"
            };
            actions_col = actions_col.child(
                ui::button(cx, "organizer-delete-col", del_label, Kind::Danger)
                    .on_press(|app: &mut App, _| {
                        if app.organizer.confirming == Some(ConfirmAction::Delete) {
                            delete_collection(app);
                        } else {
                            app.organizer.confirming = Some(ConfirmAction::Delete);
                        }
                    })
                    .build(cx)
                    .w_full(),
            );
        }
    }

    col()
        .key("organizer-sidebar")
        .w(SIDEBAR_W)
        .shrink(0.0)
        .h_full()
        .child(create_row)
        .child(ui::divider(t))
        .child(list_col)
        .child(ui::divider(t))
        .child(actions_col)
}

fn compact_collection_bar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let o = &app.organizer;
    let selected_idx = o.collections.iter().position(|c| c.id == o.collection_id);
    let options: Vec<String> = o
        .collections
        .iter()
        .map(|c| format!("{} ({})", c.name, c.item_count))
        .collect();
    let col_ids: Vec<i64> = o.collections.iter().map(|c| c.id).collect();
    let sel = ui::select("organizer-compact-col", "Collection")
        .options(options)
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
        .max_w(180.0)
        .build(cx);

    let new_field = ui::field(
        cx,
        "organizer-new-collection",
        "New collection",
        o.new_collection_name.clone(),
    )
    .placeholder("New collection")
    .on_change(|app: &mut App, _, v| app.organizer.new_collection_name = v)
    .on_submit(|app: &mut App, _| create_collection(app))
    .build(cx)
    .w(128.0);

    let add_btn = ui::button(cx, "organizer-add-collection", "Add", Kind::Quiet)
        .disabled(o.new_collection_name.trim().is_empty())
        .on_press(|app: &mut App, _| create_collection(app))
        .build(cx);

    ui::toolbar("organizer-compact-bar", width)
        .start(Item::new(sel, 160.0))
        .end(Item::new(new_field, 128.0))
        .end(Item::new(add_btn, control_w(t, "Add", false)))
        .build(app, cx)
}

// ---- Main toolbar & manual stash panel ---------------------------------------------------

fn main_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let o = &app.organizer;
    let compact = Size::of(width) == Size::Compact;

    let search_ph = if compact {
        "Search items"
    } else {
        "Search method, URL or notes"
    };
    let search_w = if compact {
        (width - 2.0 * tk.inset - 2.0 * tk.control_h - 2.0 * tk.gap).clamp(110.0, 220.0)
    } else {
        control_w(t, "Search method, URL or notes", true).clamp(170.0, 240.0)
    };
    let search = ui::field(
        cx,
        "organizer-search",
        "Search Organizer items",
        o.search.clone(),
    )
    .placeholder(search_ph)
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|app: &mut App, _, v| {
        app.organizer.search = v;
        reload_items(app);
    })
    .build(cx)
    .w(search_w);

    let all_on = o.statuses.is_empty();
    let mut bar = ui::toolbar("organizer-toolbar", width)
        .start(Item::new(search, search_w))
        .start(
            Item::new(
                ui::chip_toggle(cx, "organizer-st-all", "All", all_on)
                    .on_change(|app: &mut App, _, _| {
                        app.organizer.statuses.clear();
                        reload_items(app);
                    })
                    .build(cx),
                control_w(t, "All", false),
            )
            .fold(
                5,
                MenuOption::new("All statuses")
                    .checked(all_on)
                    .on_press(|app: &mut App, _| {
                        app.organizer.statuses.clear();
                        reload_items(app);
                    }),
            ),
        );

    for (idx, (st, label)) in ALL_STATUSES.iter().copied().enumerate() {
        let on = o.statuses.contains(&st);
        let priority = match idx {
            0..=1 => 4,
            2..=3 => 2,
            _ => 1,
        };
        bar = bar.start(
            Item::new(
                ui::chip_toggle(
                    cx,
                    &format!(
                        "organizer-st-{}",
                        label.to_ascii_lowercase().replace(' ', "-")
                    ),
                    label,
                    on,
                )
                .on_change(move |app: &mut App, _, _| {
                    if let Some(pos) = app.organizer.statuses.iter().position(|s| *s == st) {
                        app.organizer.statuses.remove(pos);
                    } else {
                        app.organizer.statuses.push(st);
                    }
                    reload_items(app);
                })
                .build(cx),
                control_w(t, label, false),
            )
            .fold(
                priority,
                MenuOption::new(label)
                    .checked(on)
                    .on_press(move |app: &mut App, _| {
                        if let Some(pos) = app.organizer.statuses.iter().position(|s| *s == st) {
                            app.organizer.statuses.remove(pos);
                        } else {
                            app.organizer.statuses.push(st);
                        }
                        reload_items(app);
                    }),
            ),
        );
    }

    let stash_latest = Item::new(
        ui::button(cx, "organizer-stash-latest", "Stash latest", Kind::Quiet)
            .on_press(|app: &mut App, _| stash_latest_traffic(app))
            .build(cx),
        control_w(t, "Stash latest", false),
    )
    .fold(
        6,
        MenuOption::new("Stash latest traffic").on_press(|app: &mut App, _| {
            stash_latest_traffic(app);
        }),
    );

    let manual_on = o.show_manual_stash;
    let manual_btn = Item::new(
        ui::chip_toggle(cx, "organizer-manual-toggle", "Manual stash", manual_on)
            .on_change(|app: &mut App, _, on| app.organizer.show_manual_stash = on)
            .build(cx),
        control_w(t, "Manual stash", false),
    )
    .fold(
        3,
        MenuOption::new("Manual stash")
            .checked(manual_on)
            .on_press(|app: &mut App, _| {
                app.organizer.show_manual_stash = !app.organizer.show_manual_stash;
            }),
    );

    let refresh = Item::new(
        ui::icon_button(
            cx,
            "organizer-refresh",
            "Reload Organizer",
            Builtin::Refresh,
        )
        .on_press(|app: &mut App, _| reload_all(app))
        .build(cx),
        tk.control_h,
    );

    bar.end(stash_latest)
        .end(manual_btn)
        .end(refresh)
        .build(app, cx)
}

fn manual_stash_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let o = &app.organizer;

    col()
        .key("organizer-manual-panel")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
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
                )
                .child(
                    ui::field(cx, "organizer-manual-url", "URL", o.manual_url.clone())
                        .placeholder("https://example.com/api")
                        .on_change(|app: &mut App, _, v| app.organizer.manual_url = v)
                        .build(cx)
                        .w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::button(cx, "organizer-manual-save", "Stash", Kind::Primary)
                        .on_press(|app: &mut App, _| submit_manual_stash(app))
                        .build(cx)
                        .shrink(0.0),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .child(
                    Textarea::new(
                        "organizer-manual-req",
                        "Raw HTTP request",
                        o.manual_request.clone(),
                    )
                    .placeholder("GET / HTTP/1.1\nHost: example.com\n\n")
                    .min_height(tk.control_h * 2.5)
                    .on_change(|app: &mut App, _, v| app.organizer.manual_request = v)
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
                )
                .child(
                    Textarea::new(
                        "organizer-manual-res",
                        "Raw HTTP response (optional)",
                        o.manual_response.clone(),
                    )
                    .placeholder("HTTP/1.1 200 OK\n\n")
                    .min_height(tk.control_h * 2.5)
                    .on_change(|app: &mut App, _, v| app.organizer.manual_response = v)
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
                ),
        )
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
        width: 76.0,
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
        width: 96.0,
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

fn fit_cols(room: f32) -> Vec<(usize, f32)> {
    let mut cols: Vec<usize> = (0..ORG_COLS.len()).collect();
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
        *w = (*w + room - total).max(path_min);
    }
    widths
}

fn items_table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let o = &app.organizer;
    let sorted: Rc<[OrganizerItem]> = Rc::from(sort_items(&o.items, o.sort));

    if sorted.is_empty() {
        let filtering = !o.search.trim().is_empty() || !o.statuses.is_empty();
        let (title, msg) = if filtering {
            (
                "No matching items",
                "Adjust or clear the status filter or search query.",
            )
        } else {
            (
                "No items in this collection",
                "Use \"Stash latest\" or \"Manual stash\" to save request/response evidence here.",
            )
        };
        return ui::empty_state(cx, "organizer-items-empty", title, Some(msg), None);
    }

    let cols: Rc<[(usize, f32)]> = Rc::from(fit_cols(width.max(260.0)));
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
                    "method" => Some(
                        grid::data(
                            &ink,
                            item.method.clone(),
                            theme::method_color(t, &item.method),
                        )
                        .weight(ink.semibold),
                    ),
                    "host" => Some(grid::data(&ink, host.clone(), ink.body).tooltip(host.clone())),
                    "path" => Some(grid::data(&ink, path.clone(), ink.body).tooltip(path.clone())),
                    "status_code" => {
                        let s = item
                            .status_code
                            .map_or_else(|| "—".to_string(), |c| c.to_string());
                        let col = theme::status_color(t, item.status_code);
                        Some(
                            grid::data(&ink, s, col)
                                .weight(ink.semibold)
                                .text_align(TextAlign::End),
                        )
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
            grid::row_of(&ink, chosen, None, min_w, cells)
                .key(format!("organizer-item-{id}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| select_item(app, id))
        },
    );

    col()
        .key("organizer-table-region")
        .w_full()
        .h_full()
        .child(head.shrink(0.0))
        .child(
            col()
                .key("organizer-table-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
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
        let label = format!("Copy {title}");
        let copied_msg = format!("{title} copied.");
        ui::icon_button(cx, &format!("{key}-copy"), &label, Builtin::Copy)
            .on_press(move |app: &mut App, act| {
                act.copy(content.clone());
                app.toast(Tone::Neutral, copied_msg.clone());
            })
            .build(cx)
    });

    let head = ui::section_header(cx, &format!("{key}-head"), title, copy_btn);

    let body = match text_opt.filter(|s| !s.is_empty()) {
        Some(raw) => {
            let lines: Rc<[String]> = Rc::from(raw.lines().map(str::to_string).collect::<Vec<_>>());
            let count = lines.len();
            // The list is as wide as the longest line, so a long line scrolls sideways
            // instead of running past its row.
            let content_w = lines
                .iter()
                .max_by_key(|l| l.chars().count())
                .map_or(0.0, |l| ui::data_w(tk.text.label.size, l) + 2.0 * tk.inset);
            let list_key = format!("{key}-lines");
            let row_prefix = key.to_string();
            col()
                .key(format!("{key}-scroll"))
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .scroll_x()
                .fill(ui::color::well(t))
                .pad_xy(0.0, tk.gap)
                .child(
                    list(
                        list_key,
                        count,
                        move |i| format!("{row_prefix}-l{i}"),
                        move |_app: &App, cx: &Cx, i| {
                            let t = cx.theme();
                            let tk = Tokens::of(t);
                            row()
                                .h(tk.text.label.line + 2.0 * space::XXS)
                                .align(Align::Center)
                                .pad_xy(tk.inset, 0.0)
                                .child(ui::text::data(t, lines[i].clone()))
                        },
                    )
                    .w_full()
                    .min_w(content_w),
                )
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

    col().key(key).w_full().h_full().child(head).child(body)
}

fn detail_region(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let o = &app.organizer;

    let Some(detail) = &o.detail else {
        return ui::empty_state(
            cx,
            "organizer-detail-empty",
            "Select an item",
            Some(
                "Inspect the stashed request and response, edit status or notes, move collections, or send to Repeater.",
            ),
            None,
        );
    };

    let item = &detail.item;
    let id = item.id;
    let compact = Size::of(width) == Size::Compact;

    let heading_str = format!("{} {}", item.method, item.url);
    let heading_w = (width * 0.30).clamp(100.0, 260.0);
    let heading_el = ui::text::data(t, heading_str.clone())
        .tooltip(heading_str)
        .w(heading_w)
        .min_w(0.0);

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
    let move_sel = ui::select("organizer-detail-move", "Move to collection")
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
        .max_w(150.0)
        .build(cx);

    let rep_btn = Item::new(
        ui::button(
            cx,
            "organizer-send-repeater",
            "Send to Repeater",
            Kind::Primary,
        )
        .on_press(|app: &mut App, act| send_to_repeater(app, act))
        .build(cx),
        control_w(t, "Send to Repeater", false),
    )
    .fold(
        3,
        MenuOption::new("Send to Repeater").on_press(|app: &mut App, act| {
            send_to_repeater(app, act);
        }),
    );

    let del_btn = Item::new(
        ui::icon_button(cx, "organizer-delete-item", "Delete item", Builtin::Trash)
            .on_press(move |app: &mut App, _| delete_item(app, id))
            .build(cx),
        tk.control_h,
    )
    .fold(
        2,
        MenuOption::new("Delete item").on_press(move |app: &mut App, _| delete_item(app, id)),
    );

    let bar = ui::toolbar("organizer-detail-bar", width)
        .start(Item::new(heading_el, heading_w))
        .end(Item::new(status_sel, 130.0))
        .end(Item::new(move_sel, 136.0))
        .end(rep_btn)
        .end(del_btn)
        .build(app, cx);

    let notes_dirty = o.notes_draft != item.notes;
    let save_notes_w = control_w(t, "Save notes", false);
    let notes_w = (width - 2.0 * tk.inset - save_notes_w - tk.gap).max(120.0);
    let notes_row = row()
        .key("organizer-notes-row")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::XS)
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
            .placeholder("Notes (press Enter or Save)")
            .on_change(|app: &mut App, _, v| app.organizer.notes_draft = v)
            .on_submit(move |app: &mut App, _| save_item_notes(app, id))
            .build(cx)
            .w(notes_w),
        )
        .child(
            ui::button(cx, "organizer-notes-save", "Save notes", Kind::Quiet)
                .disabled(!notes_dirty)
                .on_press(move |app: &mut App, _| save_item_notes(app, id))
                .build(cx)
                .shrink(0.0),
        );

    let req_well = raw_message_well(
        cx,
        "organizer-req",
        "Request",
        Some(detail.request_raw.as_str()),
        "No request stored.",
    );
    let res_well = raw_message_well(
        cx,
        "organizer-res",
        "Response",
        detail.response_raw.as_deref(),
        "No response was stashed with this item.",
    );

    let messages = if compact {
        col()
            .grow(1.0)
            .h(0.0)
            .w_full()
            .scroll_y()
            .child(req_well.h(180.0).shrink(0.0))
            .child(ui::divider(t))
            .child(res_well.h(180.0).shrink(0.0))
    } else {
        row()
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(req_well.w(0.0).grow(1.0).h_full())
            .child(ui::vdivider(t))
            .child(res_well.w(0.0).grow(1.0).h_full())
    };

    col()
        .key("organizer-detail")
        .w_full()
        .h_full()
        .child(bar)
        .child(notes_row)
        .child(ui::divider(t))
        .child(messages)
}

// ---- Root view ---------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Organizer);
    let compact = app.pane_size(cx, Pane::Organizer) == Size::Compact;
    let main_w = if compact {
        width
    } else {
        (width - SIDEBAR_W - 1.0).max(260.0)
    };

    let mut main_col = col()
        .key("organizer-main")
        .w(0.0)
        .grow(1.0)
        .h_full()
        .child(main_toolbar(app, cx, main_w));

    if app.organizer.show_manual_stash {
        main_col = main_col
            .child(ui::divider(t))
            .child(manual_stash_panel(app, cx));
    }

    let table_min = 4.0 * tk.row_h;
    let detail_min = 5.0 * tk.row_h;
    main_col = main_col
        .child(ui::divider(t))
        .child(
            items_table(app, cx, main_w)
                .w_full()
                .grow(42.0)
                .h(0.0)
                .min_h(table_min),
        )
        .child(ui::divider(t))
        .child(
            detail_region(app, cx, main_w)
                .w_full()
                .grow(58.0)
                .h(0.0)
                .min_h(detail_min),
        );

    if compact {
        col()
            .key("organizer-pane")
            .w_full()
            .h_full()
            .child(compact_collection_bar(app, cx, width))
            .child(ui::divider(t))
            .child(main_col.w_full())
    } else {
        row()
            .key("organizer-pane")
            .w_full()
            .h_full()
            .child(sidebar_view(app, cx))
            .child(ui::vdivider(t))
            .child(main_col)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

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

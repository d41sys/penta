//! The queue: the held HTTP messages and WebSocket frames in one table, oldest first, and the
//! shown one below in an editor (Raw, Pretty, Headers, Hex; a held response also shows the
//! request it answers). Forward sends the edit (or the message unchanged), Drop answers the
//! client with Penta's 502 page.

use std::collections::HashMap;

use penta_core::HeaderList;
use penta_proxy::{
    HeldWsFrame, InterceptPhase, InterceptResolution, PendingIntercept, QuickExclusion,
    decode_body_b64, encode_body_b64, path_directory, path_extension,
};
use weft::kit::{ContextMenu, Dropdown, MenuOption, Tone};
use weft::{Act, ContextEvent, Cross, Cx, El, KeyEvent, Role, Side, TextAlign, col, el, list};

use super::table::{W, cell, data, fit, head, note, row_of, words};
use super::{clock, code};
use crate::App;
use crate::http_text::{RawRequest, parse_request, parse_response, request_text, response_text};
use crate::panes::message::{self, MenuKind, Message};
use crate::panes::websockets::{PayloadViewMode, format_bytes};
use crate::panes::{Pane, editor};
use crate::ui::{self, FadeScroll, Size, grid, text as role};

/// A held message and its editor text, made once when it arrives.
pub struct Held {
    pub item: PendingIntercept,
    /// The text the editor starts from.
    text: String,
    /// For a held response, the request it answers as it went upstream.
    sent: Option<String>,
    /// How long its body is.
    bytes: usize,
}

#[derive(Default)]
pub struct State {
    /// The held messages, by id (oldest first).
    pub items: Vec<Held>,
    pub selected: Option<u64>,
    /// Edits of held messages, kept while another one is shown, until it is resolved.
    drafts: HashMap<u64, String>,
    /// The Inspector view's new rows and last refused edit.
    inspector: editor::InspectorState,
    /// A forward, drop, quick exclusion or bulk action is in flight.
    pub busy: bool,
}

impl State {
    pub(super) fn selected_held(&self) -> Option<&Held> {
        let id = self.selected?;
        self.items.iter().find(|h| h.item.id == id)
    }

    /// The held messages are now `items`: the selection stays on its message while it is held,
    /// then moves to the next one (see [`next_selected_id`]).
    pub fn set_items(&mut self, mut items: Vec<PendingIntercept>) {
        items.sort_by_key(|i| i.id);
        let previous: Vec<u64> = self.items.iter().map(|h| h.item.id).collect();
        let current: Vec<u64> = items.iter().map(|i| i.id).collect();
        self.selected = next_selected_id(&previous, &current, self.selected);
        self.drafts.retain(|id, _| current.contains(id));
        let mut old: HashMap<u64, Held> = self.items.drain(..).map(|h| (h.item.id, h)).collect();
        self.items = items
            .into_iter()
            .map(|item| match old.remove(&item.id) {
                Some(held) if held.item == item => held,
                _ => Held {
                    text: message_text(&item),
                    sent: sent_request_text(&item),
                    bytes: body_len(&item.body_b64),
                    item,
                },
            })
            .collect();
    }
}

/// Which held message to show after the queue changed: the selected one while it is held; once
/// it is gone, the next one after it in the old order, then the one before it, then the oldest.
fn next_selected_id(previous: &[u64], current: &[u64], selected: Option<u64>) -> Option<u64> {
    if let Some(id) = selected.filter(|id| current.contains(id)) {
        return Some(id);
    }
    if let Some(at) = selected.and_then(|id| previous.iter().position(|&p| p == id)) {
        let held = |id: &&u64| current.contains(id);
        if let Some(&after) = previous[at + 1..].iter().find(held) {
            return Some(after);
        }
        if let Some(&before) = previous[..at].iter().rev().find(held) {
            return Some(before);
        }
    }
    current.first().copied()
}

fn version(item: &PendingIntercept) -> &str {
    if item.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        &item.http_version
    }
}

/// `scheme://host:port/path`: the port is always shown, so the target is never ambiguous.
fn full_target(item: &PendingIntercept) -> String {
    format!(
        "{}://{}{}",
        item.scheme,
        authority(&item.host, &item.scheme),
        item.path
    )
}

/// `host:port` lowercased, with the scheme's default port filled in.
fn authority(host_port: &str, scheme: &str) -> String {
    let value = host_port.trim().to_ascii_lowercase();
    let has_port = value
        .rsplit_once(':')
        .is_some_and(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    if has_port {
        value
    } else {
        let port = if scheme == "https" { 443 } else { 80 };
        format!("{value}:{port}")
    }
}

/// Why an edited request would leave its held target, or `None` when it stays
/// (`targetChangeError`). The proxy refuses other targets the same way.
pub fn target_error(item: &PendingIntercept, draft: &str) -> Option<String> {
    if item.phase != InterceptPhase::Request {
        return None;
    }
    let edit = parse_request(draft).ok()?;
    let refuse = |to: &str| {
        Some(format!(
            "This message is held for {}://{}; the edit points it at {to}. Send it to Repeater to aim at another host.",
            item.scheme, item.host
        ))
    };
    let target = edit.target.trim();
    let lower = target.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let (scheme, rest) = lower.split_once("://")?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if scheme != item.scheme
            || authority(&rest[..end], scheme) != authority(&item.host, &item.scheme)
        {
            return refuse(target);
        }
    }
    let hosts: Vec<&str> = edit
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim())
        .collect();
    if hosts.len() > 1 {
        let all: Vec<String> = hosts.iter().map(|h| format!("Host: {h}")).collect();
        return refuse(&all.join(", "));
    }
    let held_host = item.headers.get("host").map(str::trim);
    if let Some(&edited) = hosts.first()
        && !held_host.is_some_and(|h| h.eq_ignore_ascii_case(edited))
        && authority(edited, &item.scheme) != authority(&item.host, &item.scheme)
    {
        return refuse(&format!("Host: {edited}"));
    }
    None
}

/// The raw request of `item` with these headers and body; a `Host` line is added when the
/// headers have none, so the target is always in the text.
fn request_raw(item: &PendingIntercept, headers: &HeaderList, body: &str) -> String {
    let headers = if headers.contains("host") {
        headers.clone()
    } else {
        let mut with_host = HeaderList::new();
        with_host.push("Host", item.host.clone());
        for (name, value) in headers.iter() {
            with_host.push(name, value);
        }
        with_host
    };
    let target = if item.path.is_empty() {
        "/"
    } else {
        &item.path
    };
    request_text(&RawRequest {
        method: item.method.clone(),
        target: target.to_string(),
        version: version(item).to_string(),
        headers,
        body: body.to_string(),
    })
}

/// The editor text of a held message: its request or status line, headers, a blank line and
/// the body (empty when the body is binary).
pub fn message_text(item: &PendingIntercept) -> String {
    let body = item.body_text.as_deref().unwrap_or_default();
    match item.phase {
        InterceptPhase::Request => request_raw(item, &item.headers, body),
        InterceptPhase::Response => response_text(
            item.status_code.unwrap_or_default(),
            version(item),
            &item.headers,
            body,
        ),
    }
}

/// For a held response, the request it answers as it went upstream.
pub fn sent_request_text(item: &PendingIntercept) -> Option<String> {
    let sent = item.request.as_ref()?;
    let body = match &sent.body_text {
        Some(body) => body.clone(),
        None => format!("[Binary body, {} bytes]", body_len(&sent.body_b64)),
    };
    Some(request_raw(item, &sent.headers, &body))
}

fn body_len(body_b64: &str) -> usize {
    decode_body_b64(body_b64).map_or(0, |b| b.len())
}

/// What Forward sends for `item` with the editor's text `draft` (`None`: unedited): the message
/// unchanged, or the parsed edit. A binary body cannot be edited; its bytes go unchanged.
/// `hold_response` holds the response to a request even while Responses is off.
pub fn resolution_for(
    item: &PendingIntercept,
    draft: Option<&str>,
    hold_response: bool,
) -> Result<InterceptResolution, String> {
    let Some(draft) = draft.filter(|d| *d != message_text(item)) else {
        return Ok(InterceptResolution::Forward {
            intercept_response: hold_response,
        });
    };
    match item.phase {
        InterceptPhase::Request => {
            if let Some(e) = target_error(item, draft) {
                return Err(e);
            }
            let edit = parse_request(draft)?;
            Ok(InterceptResolution::Modify {
                body_b64: edited_body(item, &edit.body)?,
                method: Some(edit.method),
                path: Some(edit.target),
                status_code: None,
                headers: edit.headers,
                intercept_response: hold_response,
            })
        }
        InterceptPhase::Response => {
            let edit = parse_response(draft)?;
            Ok(InterceptResolution::Modify {
                body_b64: edited_body(item, &edit.body)?,
                method: None,
                path: None,
                status_code: Some(edit.status),
                headers: edit.headers,
                intercept_response: false,
            })
        }
    }
}

/// The edited body, base64, or `None` to send the held bytes unchanged.
fn edited_body(item: &PendingIntercept, body: &str) -> Result<Option<String>, String> {
    match &item.body_text {
        None if body.is_empty() => Ok(None),
        None => Err("This body is binary; edit only the start line and headers.".to_string()),
        Some(held) if body == held || body == held.replace("\r\n", "\n") => Ok(None),
        Some(_) => Ok(Some(encode_body_b64(body.as_bytes()))),
    }
}

/// The message `id` was forwarded or dropped: off the list at once, then read again.
fn settle(app: &mut App, id: u64) {
    let s = &mut app.intercept;
    s.generation += 1;
    let rest = s
        .queue
        .items
        .iter()
        .filter(|h| h.item.id != id)
        .map(|h| h.item.clone())
        .collect();
    s.queue.set_items(rest);
    s.recount();
    super::refresh(app);
}

fn resolve(app: &mut App, id: u64, resolution: InterceptResolution) {
    let Some(host) = app.host.clone() else { return };
    if app.intercept.queue.busy {
        return;
    }
    app.intercept.queue.busy = true;
    let controller = host.intercept();
    app.spawn(
        async move {
            let c = controller
                .await
                .ok_or_else(|| "The proxy is not running.".to_string())?;
            c.resolve(id, resolution).map_err(|e| e.to_string())
        },
        move |app, _, result| {
            app.intercept.queue.busy = false;
            match result {
                Ok(()) => settle(app, id),
                Err(e) => {
                    app.toast(Tone::Danger, e);
                    super::refresh(app);
                }
            }
        },
    );
}

fn forward_selected(app: &mut App, hold_response: bool) {
    let q = &app.intercept.queue;
    let Some(held) = q.selected_held() else {
        return;
    };
    let id = held.item.id;
    match resolution_for(
        &held.item,
        q.drafts.get(&id).map(String::as_str),
        hold_response,
    ) {
        Ok(resolution) => resolve(app, id, resolution),
        Err(e) => app.toast(Tone::Danger, e),
    }
}

/// Forward the selected message, edited when its text changed. A parse error or a refused
/// edit leaves it held.
fn forward(app: &mut App) {
    forward_selected(app, false);
}

fn drop_selected(app: &mut App) {
    if let Some(id) = app.intercept.queue.selected {
        resolve(
            app,
            id,
            InterceptResolution::Drop {
                reason: "Dropped by operator".to_string(),
            },
        );
    }
}

/// Forward all or Drop all; the emptied queue shows the result, only failures toast.
fn resolve_all(app: &mut App, drop: bool) {
    let Some(host) = app.host.clone() else { return };
    if app.intercept.queue.busy {
        return;
    }
    app.intercept.queue.busy = true;
    app.spawn(host.intercept_resolve_all(drop), |app, _, _| {
        app.intercept.queue.busy = false;
        app.intercept.generation += 1;
        super::refresh(app);
    });
}

/// "Skip this host" / "Skip this directory" / "Skip .ext": an exclude rule on top, saved, and
/// the message forwarded.
fn quick_exclude(app: &mut App, id: u64, kind: QuickExclusion) {
    let Some(host) = app.host.clone() else { return };
    if app.intercept.queue.busy {
        return;
    }
    app.intercept.queue.busy = true;
    app.spawn(
        host.intercept_quick_exclusion(id, kind),
        |app, _, result| {
            app.intercept.queue.busy = false;
            app.intercept.generation += 1;
            match result {
                Ok(rule) => app.toast(
                    Tone::Neutral,
                    format!("Added exclude rule: {}.", super::rules::describe(&rule)),
                ),
                Err(e) => app.toast(Tone::Danger, e),
            }
            super::refresh(app);
        },
    );
}

/// The selected request, with its edits, in a new Repeater tab.
fn to_repeater(app: &mut App, act: &mut Act) {
    let q = &app.intercept.queue;
    let Some(held) = q.selected_held() else {
        return;
    };
    let item = &held.item;
    let raw = q.drafts.get(&item.id).unwrap_or(&held.text).clone();
    let held_bytes = decode_body_b64(&item.body_b64).unwrap_or_default();
    let (url, body) = match parse_request(&raw) {
        Ok(edit) => {
            let target = edit.target.trim();
            let url = if target.starts_with("http://") || target.starts_with("https://") {
                target.to_string()
            } else {
                format!(
                    "{}://{}{}",
                    item.scheme,
                    authority(&item.host, &item.scheme),
                    target
                )
            };
            let body = match edited_body(item, &edit.body) {
                Ok(Some(b64)) => decode_body_b64(&b64).unwrap_or_default(),
                _ => held_bytes,
            };
            (url, body)
        }
        Err(_) => (full_target(item), held_bytes),
    };
    crate::panes::repeater::load_request(app, act, &url, raw, body);
}

/// A row of the queue: a held HTTP message or a held WebSocket frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Http(u64),
    Ws(u64),
}

/// The queue's rows, oldest first: the held messages and the held frames in one list.
pub fn entries(s: &super::State) -> Vec<Entry> {
    let mut all: Vec<(i64, u8, u64, Entry)> = s
        .queue
        .items
        .iter()
        .map(|h| {
            let at = i64::try_from(h.item.held_at_ms).unwrap_or(i64::MAX);
            (at, 0, h.item.id, Entry::Http(h.item.id))
        })
        .chain(
            s.ws.held
                .iter()
                .map(|f| (f.held_at_ms, 1, f.id, Entry::Ws(f.id))),
        )
        .collect();
    all.sort_by_key(|&(at, kind, id, _)| (at, kind, id));
    all.into_iter().map(|(_, _, _, e)| e).collect()
}

/// The row the editor shows: the one last chosen, else whichever kind is held.
pub fn shown(s: &super::State) -> Option<Entry> {
    let ws = s.ws.selected_frame().map(|f| Entry::Ws(f.id));
    let http = s.queue.selected_held().map(|h| Entry::Http(h.item.id));
    if s.ws_focus { ws.or(http) } else { http.or(ws) }
}

fn entry_key(e: Entry) -> String {
    match e {
        Entry::Http(id) => row_key(id),
        Entry::Ws(id) => format!("intercept-queue:w{id}"),
    }
}

fn choose(app: &mut App, act: &mut Act, e: Entry) {
    let s = &mut app.intercept;
    match e {
        Entry::Http(id) => {
            s.queue.selected = Some(id);
            s.ws_focus = false;
        }
        Entry::Ws(id) => {
            s.ws.selected = Some(id);
            s.ws_focus = true;
        }
    }
    act.scroll_into_view(entry_key(e));
}

/// Forward the message the editor shows, with its edits.
pub fn forward_shown(app: &mut App) {
    match shown(&app.intercept) {
        Some(Entry::Http(_)) => forward(app),
        Some(Entry::Ws(_)) => super::ws::forward(app),
        None => {}
    }
}

/// Forward the shown request, and hold its response even while Responses is off.
pub fn forward_hold(app: &mut App) {
    if let Some(Entry::Http(_)) = shown(&app.intercept) {
        forward_selected(app, true);
    }
}

/// Drop the message the editor shows.
pub fn drop_shown(app: &mut App) {
    match shown(&app.intercept) {
        Some(Entry::Http(_)) => drop_selected(app),
        Some(Entry::Ws(_)) => super::ws::drop_selected(app),
        None => {}
    }
}

/// Forward every held message and frame unchanged.
pub fn forward_all(app: &mut App) {
    if !app.intercept.queue.items.is_empty() {
        resolve_all(app, false);
    }
    super::ws::forward_all(app);
}

/// Drop every held message and frame.
pub fn drop_all(app: &mut App) {
    if !app.intercept.queue.items.is_empty() {
        resolve_all(app, true);
    }
    super::ws::drop_all(app);
}

/// The shown request skips the queue from now on: an exclude rule for its host or its file
/// extension, and the request forwarded.
pub fn skip(app: &mut App, kind: QuickExclusion) {
    if let Some(Entry::Http(id)) = shown(&app.intercept) {
        quick_exclude(app, id, kind);
    }
}

/// The directory item for the shown request: "Skip /api/v1/" with its directory, or at the
/// root, where a directory would be the whole host, the host exclusion labelled as one.
pub fn directory_skip(app: &App) -> (String, QuickExclusion) {
    let path = match shown(&app.intercept) {
        Some(Entry::Http(_)) => app
            .intercept
            .queue
            .selected_held()
            .map(|h| h.item.path.as_str()),
        _ => None,
    };
    let Some(path) = path else {
        return ("Skip this directory".to_string(), QuickExclusion::Directory);
    };
    match path_directory(path) {
        Some(dir) => (
            format!("Skip {}", clip_directory(&dir)),
            QuickExclusion::Directory,
        ),
        None => (
            "Skip this host (the path is /)".to_string(),
            QuickExclusion::Host,
        ),
    }
}

/// A directory short enough for a menu item: its first 40 characters, then "…".
fn clip_directory(dir: &str) -> String {
    const MAX: usize = 40;
    match dir.char_indices().nth(MAX) {
        Some((at, _)) => format!("{}…", &dir[..at]),
        None => dir.to_string(),
    }
}

/// The extension of the shown request's path, for "Skip .ext".
pub fn shown_extension(app: &App) -> Option<String> {
    let Some(Entry::Http(_)) = shown(&app.intercept) else {
        return None;
    };
    path_extension(&app.intercept.queue.selected_held()?.item.path)
}

/// The shown request, edits included, in a new Repeater tab.
pub fn shown_to_repeater(app: &mut App, act: &mut Act) {
    if let Some(Entry::Http(_)) = shown(&app.intercept) {
        to_repeater(app, act);
    }
}

/// The shown message's request line and target for the action bar: "Request to <url>".
pub fn target_words(app: &App) -> Option<String> {
    let s = &app.intercept;
    match shown(s)? {
        Entry::Http(_) => {
            let item = &s.queue.selected_held()?.item;
            let what = match item.phase {
                InterceptPhase::Request => "Request to",
                InterceptPhase::Response => "Response from",
            };
            Some(format!("{what} {}", full_target(item)))
        }
        Entry::Ws(_) => {
            let f = s.ws.selected_frame()?;
            Some(format!(
                "{} frame {}",
                super::ws::direction_word(f.direction),
                f.url
            ))
        }
    }
}

/// Whether the shown message cannot be forwarded as edited (a target change, bad hex).
pub fn forward_blocked(app: &App) -> bool {
    let s = &app.intercept;
    match shown(s) {
        Some(Entry::Http(id)) => s
            .queue
            .selected_held()
            .zip(s.queue.drafts.get(&id))
            .is_some_and(|(h, d)| target_error(&h.item, d).is_some()),
        Some(Entry::Ws(_)) => s.ws.draft_error().is_some(),
        None => true,
    }
}

/// The ⌘⇧F and ⌘⇧X shortcuts: they act while the Intercept queue is the one shown.
pub fn shortcut(app: &mut App, drop: bool) {
    if !app.pane_visible(Pane::Intercept) || app.intercept.tab != super::Tab::Queue {
        return;
    }
    if drop {
        drop_shown(app);
    } else {
        forward_shown(app);
    }
}

fn set_draft(app: &mut App, id: u64, text: String) {
    let q = &mut app.intercept.queue;
    let original = q.items.iter().find(|h| h.item.id == id).map(|h| &h.text);
    if original == Some(&text) {
        q.drafts.remove(&id);
    } else {
        q.drafts.insert(id, text);
    }
}

/// Up, Down, Home and End walk the queue (`steppedSelection`).
fn step(app: &mut App, act: &mut Act, ev: &KeyEvent) -> bool {
    let m = ev.mods;
    if m.cmd || m.alt || m.ctrl || m.shift {
        return false;
    }
    let all = entries(&app.intercept);
    let Some(last) = all.len().checked_sub(1) else {
        return false;
    };
    let at = shown(&app.intercept).and_then(|e| all.iter().position(|&x| x == e));
    let to = match ev.key.as_str() {
        "ArrowDown" => at.map_or(0, |p| (p + 1).min(last)),
        "ArrowUp" => at.map_or(last, |p| p.saturating_sub(1)),
        "Home" => 0,
        "End" => last,
        _ => return false,
    };
    if let Some(&e) = all.get(to) {
        choose(app, act, e);
    }
    true
}

fn row_key(id: u64) -> String {
    format!("intercept-queue:r{id}")
}

/// The queue's columns (time, type, direction, method, URL, status, length): URL takes what
/// the fixed ones leave; time, status and length leave as the pane narrows.
fn columns(ink: &grid::Ink, size: Size) -> Vec<(&'static str, &'static str, W)> {
    let mut cols = Vec::new();
    if size != Size::Compact {
        cols.push(("time", "Time", "00:00:00"));
    }
    cols.extend([
        ("type", "Type", "HTTP"),
        ("direction", "Direction", "Response"),
        ("method", "Method", "OPTIONS"),
    ]);
    let mut out: Vec<(&str, &str, W)> = cols
        .into_iter()
        .enumerate()
        .map(|(i, (id, title, widest))| (id, title, fit(ink, i, widest)))
        .collect();
    out.push(("url", "URL", W::Share(1.0)));
    if size != Size::Compact {
        let n = out.len();
        out.push(("status", "Status", fit(ink, n, "Status")));
    }
    if size == Size::Wide {
        let n = out.len();
        out.push(("length", "Length", fit(ink, n, "999.9 KB")));
    }
    out
}

/// What one row shows, column by column.
struct Cells {
    time: String,
    kind: &'static str,
    direction: String,
    method: El<App>,
    url: String,
    status: String,
    length: String,
    label: String,
}

fn http_cells(cx: &Cx, held: &Held) -> Cells {
    let item = &held.item;
    let (direction, status) = match item.phase {
        InterceptPhase::Request => ("Request", String::new()),
        InterceptPhase::Response => (
            "Response",
            item.status_code.map(|c| c.to_string()).unwrap_or_default(),
        ),
    };
    let url = full_target(item);
    Cells {
        time: clock(item.held_at_ms),
        kind: "HTTP",
        direction: direction.to_string(),
        method: role::method(cx.theme(), &item.method).tooltip(item.method.clone()),
        label: format!("{direction} {}: {} {url}", item.id, item.method),
        url,
        status,
        length: format_bytes(i64::try_from(held.bytes).ok()),
    }
}

fn ws_cells(cx: &Cx, ink: &grid::Ink, f: &HeldWsFrame) -> Cells {
    let direction = super::ws::direction_word(f.direction);
    Cells {
        time: clock(u64::try_from(f.held_at_ms).unwrap_or_default()),
        kind: "WS",
        direction: direction.to_string(),
        method: data(ink, f.opcode.as_str(), cx.theme().colors.text_body),
        label: format!("WebSocket frame {}: {direction} {}", f.id, f.url),
        url: f.url.clone(),
        status: String::new(),
        length: format_bytes(i64::try_from(f.payload.len()).ok()),
    }
}

fn queue_row(app: &App, cx: &Cx, e: Entry) -> El<App> {
    let t = cx.theme();
    let c = &t.colors;
    let ink = grid::Ink::of(t);
    let size = app.pane_size(cx, Pane::Intercept);
    let s = &app.intercept;
    let cells = match e {
        Entry::Http(id) => s
            .queue
            .items
            .iter()
            .find(|h| h.item.id == id)
            .map(|h| http_cells(cx, h)),
        Entry::Ws(id) => {
            s.ws.held
                .iter()
                .find(|f| f.id == id)
                .map(|f| ws_cells(cx, &ink, f))
        }
    };
    let Some(mut cells) = cells else {
        return el();
    };
    let chosen = shown(s) == Some(e);
    let ink_of = if chosen { c.text_strong } else { c.text_body };
    let key = entry_key(e);
    let mut method = Some(std::mem::replace(&mut cells.method, el()));
    let row_cells = columns(&ink, size)
        .into_iter()
        .enumerate()
        .map(|(i, (col, _, w))| {
            let inner = match col {
                "time" => data(&ink, cells.time.clone(), c.text_muted),
                "type" => words(&ink, cells.kind, c.text_muted),
                "direction" => words(&ink, cells.direction.clone(), ink_of),
                "method" => method.take().unwrap_or_else(el),
                "url" => data(&ink, cells.url.clone(), ink_of),
                "status" => data(&ink, cells.status.clone(), ink_of),
                _ => data(&ink, cells.length.clone(), c.text_muted).text_align(TextAlign::End),
            };
            cell(&ink, i, w, inner.key(format!("{key}-{col}")))
        })
        .collect::<Vec<_>>();
    row_of(key, &ink, chosen, row_cells)
        .role(Role::Option)
        .label(cells.label)
        .on_press_with(move |s: &mut App, a| {
            choose(s, a, e);
            a.focus("intercept-queue");
        })
        .on_context_menu_with(move |s: &mut App, a, ev: ContextEvent| {
            choose(s, a, e);
            s.intercept.menu.open_at(ev.at);
        })
}

/// The shown request as the tools take it: its edits, and its held body bytes.
fn shown_message(app: &App) -> Option<Message> {
    let q = &app.intercept.queue;
    let held = q.selected_held()?;
    let raw = q.drafts.get(&held.item.id).unwrap_or(&held.text).clone();
    let mut msg = match held.item.phase {
        InterceptPhase::Request => {
            Message::from_raw(&full_target(&held.item), raw, None, "Intercept")
        }
        InterceptPhase::Response => Message::from_raw(
            &full_target(&held.item),
            held.sent.clone().unwrap_or_default(),
            Some(raw),
            "Intercept",
        ),
    };
    if held.item.phase == InterceptPhase::Request {
        msg.request_body = held_body_bytes(&held.item, &msg.request);
    }
    Some(msg)
}

/// The held body bytes the tools send for a request shown as `raw`: only while its body is
/// unedited, or binary (the text cannot carry it). An edited text body is `None`, so the
/// message takes the body from the edited text.
fn held_body_bytes(item: &PendingIntercept, raw: &str) -> Option<Vec<u8>> {
    let body = parse_request(raw).ok()?.body;
    match edited_body(item, &body) {
        Ok(Some(_)) => None,
        Ok(None) | Err(_) => decode_body_b64(&item.body_b64).ok(),
    }
}

/// The row menu: the message menu with Forward, Drop and the quick rules for a held request
/// or response; Forward and Drop for a frame.
fn menu_items(app: &App, cx: &Cx) -> Vec<MenuOption<App>> {
    let busy = app.intercept.queue.busy || app.intercept.ws.busy;
    let blocked = forward_blocked(app);
    let mut own = vec![
        MenuOption::new("Forward")
            .disabled(busy || blocked)
            .on_press(|s: &mut App, _| forward_shown(s)),
    ];
    if let Some(Entry::Http(_)) = shown(&app.intercept) {
        let request = app
            .intercept
            .queue
            .selected_held()
            .is_some_and(|h| h.item.phase == InterceptPhase::Request);
        if request {
            own.push(
                MenuOption::new("Forward and hold response")
                    .disabled(busy || blocked)
                    .on_press(|s: &mut App, _| forward_hold(s)),
            );
        }
    }
    own.push(
        MenuOption::new("Drop")
            .disabled(busy)
            .danger(true)
            .on_press(|s: &mut App, _| drop_shown(s)),
    );
    let Some(msg) =
        shown_message(app).filter(|_| matches!(shown(&app.intercept), Some(Entry::Http(_))))
    else {
        return own;
    };
    own.push(MenuOption::separator());
    own.push(
        MenuOption::new("Skip this host")
            .disabled(busy)
            .on_press(|s: &mut App, _| skip(s, QuickExclusion::Host)),
    );
    let (dir_label, dir_kind) = directory_skip(app);
    own.push(
        MenuOption::new(dir_label)
            .disabled(busy)
            .on_press(move |s: &mut App, _| skip(s, dir_kind)),
    );
    if let Some(ext) = shown_extension(app) {
        own.push(
            MenuOption::new(format!("Skip .{ext}"))
                .disabled(busy)
                .on_press(|s: &mut App, _| skip(s, QuickExclusion::Extension)),
        );
    }
    message::menu(app, cx, &msg, MenuKind::default().extra(own))
}

/// The queue: the head, then the held messages and frames, oldest first.
pub fn table(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let cols: Vec<(&str, W)> = columns(&ink, size)
        .into_iter()
        .map(|(_, title, w)| (title, w))
        .collect();
    let all = entries(&app.intercept);
    let keys = all.clone();
    let rows = list(
        "intercept-queue-rows",
        all.len(),
        move |i| keys.get(i).copied().map(entry_key).unwrap_or_default(),
        move |app, cx, i| match all.get(i) {
            Some(&e) => queue_row(app, cx, e),
            None => el(),
        },
    )
    .w_full();
    let body = col()
        .role(Role::ListBox)
        .label("Held messages")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "intercept-queue", ui::Surface::Island)
        .focusable()
        // The selected row is where the keys act.
        .focus_ring(weft::Color::TRANSPARENT)
        .on_key_with(step)
        .child(rows);
    col()
        .key("intercept-queue-box")
        .w_full()
        .h_full()
        .child(head("intercept-queue-head", cx, &ink, &cols))
        .child(
            ContextMenu::new("intercept-menu", body)
                .items(menu_items(app, cx))
                .bind(&app.intercept.menu, |s: &mut App| &mut s.intercept.menu)
                .build(cx),
        )
}

/// The editor's views of a held HTTP message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum View {
    #[default]
    Raw,
    Pretty,
    /// The message editor's Inspector over the held message, editing it.
    Inspector,
    Hex,
    /// A held response's request, as it went upstream.
    Sent,
}

const VIEWS: [(View, &str); 5] = [
    (View::Raw, "Raw"),
    (View::Pretty, "Pretty"),
    (View::Inspector, "Inspector"),
    (View::Hex, "Hex"),
    (View::Sent, "Request"),
];

/// `text` with its body indented when the body is JSON; as it is otherwise.
fn pretty(text: &str) -> String {
    let split = text
        .find("\r\n\r\n")
        .map(|at| (at, 4))
        .or_else(|| text.find("\n\n").map(|at| (at, 2)));
    let Some((at, sep)) = split else {
        return text.to_string();
    };
    match crate::panes::repeater::message::pretty_json(&text[at + sep..]) {
        Some(body) => format!("{}\n\n{body}", &text[..at]),
        None => text.to_string(),
    }
}

/// The Inspector over held message `id` (`source`, the draft if edited): a held request's
/// tables, or a held response's headers, each edit becoming the draft as a raw edit would.
fn inspector_view(app: &App, cx: &Cx, id: u64, request: bool, source: &str) -> El<App> {
    let msg = if request {
        Message {
            request: source.to_string(),
            ..Message::default()
        }
    } else {
        Message {
            response: Some(source.to_string()),
            ..Message::default()
        }
    };
    let edits = editor::Edits::new(&app.intercept.queue.inspector, |s: &mut App| {
        &mut s.intercept.queue.inspector
    });
    let edits = if request {
        edits.on_request(move |s: &mut App, _, t| set_draft(s, id, t))
    } else {
        edits.on_response(move |s: &mut App, _, t| set_draft(s, id, t))
    };
    editor::inspector(cx, "intercept-inspector", &msg, None, Some(edits))
}

fn read_only(cx: &Cx, key: &str, text: String) -> El<App> {
    let version = ui::text_version(&text);
    col()
        .key(format!("{key}-box"))
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::code_view(key.to_string(), text, version).build(cx))
}

fn http_editor(app: &App, cx: &Cx, size: Size, held: &Held) -> El<App> {
    let t = cx.theme();
    let c = &t.colors;
    let s = &app.intercept;
    let item = &held.item;
    let id = item.id;
    let draft = s.queue.drafts.get(&id);
    let request = item.phase == InterceptPhase::Request;
    let views: Vec<(View, &str)> = VIEWS
        .into_iter()
        .filter(|(v, _)| *v != View::Sent || held.sent.is_some())
        .collect();
    let view = if views.iter().any(|(v, _)| *v == s.view) {
        s.view
    } else {
        View::Raw
    };
    let at = views.iter().position(|(v, _)| *v == view);
    let picks: Vec<View> = views.iter().map(|(v, _)| *v).collect();
    let tabs = ui::segmented(
        "intercept-view",
        "Message view",
        views.iter().map(|(_, l)| *l),
    )
    .selected(at)
    .on_select(move |s: &mut App, _, i| {
        s.intercept.view_open = false;
        if let Some(&v) = picks.get(i) {
            s.intercept.view = v;
        }
    })
    .fold(size, s.view_open, |s: &mut App, open| {
        s.intercept.view_open = open;
    })
    .build(cx);
    let action_trigger =
        ui::button(cx, "intercept-action-trigger", "Action", ui::Kind::Quiet).build(cx);
    let action = Dropdown::custom("intercept-action", "Action", action_trigger)
        .items(menu_items(app, cx))
        .open(s.action_open)
        .placement(Side::Bottom, Cross::End)
        .on_open(|s: &mut App, open| s.intercept.action_open = open)
        .build(cx);
    let mut trailing = vec![action, tabs];
    if view == View::Sent && item.request.as_ref().is_some_and(|r| r.was_held) {
        trailing.insert(
            0,
            ui::tag(cx, "Held by you", Tone::Neutral).key("intercept-held-by-you"),
        );
    }
    let title = if request { "Request" } else { "Response" };
    let source = draft.unwrap_or(&held.text);
    let body = match view {
        View::Raw => {
            let phase = if request { "request" } else { "response" };
            let scope = format!("{id}-{phase}");
            let held_text = ui::bounded::shown("intercept-editor", &scope, source);
            let mut raw = col().key("intercept-editor-text").w_full().grow(1.0).h(0.0);
            if let Some(total) = held_text.capped {
                raw = raw.child(ui::bounded::strip(
                    cx,
                    "intercept-editor",
                    &scope,
                    total,
                    Some(|app| find_held(app).map(str::to_string)),
                ));
            }
            raw = raw.child(ui::code_editor(
                cx,
                "intercept-editor",
                code(
                    "intercept-editor",
                    format!("Raw intercepted {phase} {id}"),
                    held_text.head,
                    "http",
                )
                .read_only(false)
                .on_change(move |s: &mut App, _, text: String| {
                    set_draft(s, id, ui::bounded::merged("intercept-editor", &scope, text))
                }),
            ));
            if let Some(e) = draft.and_then(|d| target_error(item, d)) {
                raw = raw.child(note(cx, "intercept-target-error", e, c.danger).role(Role::Alert));
            }
            if item.body_text.is_none() {
                raw = raw.child(note(
                    cx,
                    "intercept-binary-note",
                    format!(
                        "Binary body, {} bytes. Edit only the start line and headers; the bytes are forwarded unchanged.",
                        held.bytes
                    ),
                    c.text_muted,
                ));
            }
            raw
        }
        View::Pretty => read_only(cx, "intercept-pretty", pretty(source)),
        View::Inspector => inspector_view(app, cx, id, request, source),
        View::Hex => {
            let mut bytes = source.as_bytes().to_vec();
            if item.body_text.is_none() {
                bytes.extend(decode_body_b64(&item.body_b64).unwrap_or_default());
            }
            read_only(
                cx,
                "intercept-hex",
                crate::panes::repeater::message::hex_lines(&bytes).join("\n"),
            )
        }
        View::Sent => ui::code_editor(
            cx,
            "intercept-sent-request",
            code(
                "intercept-sent-request",
                format!("Request {id} as it was sent"),
                held.sent.as_deref().unwrap_or_default(),
                "http",
            ),
        ),
    };
    col()
        .key("intercept-message")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "intercept-editor-head",
            title,
            trailing,
        ))
        .child(body)
}

fn ws_editor(app: &App, cx: &Cx, size: Size, frame: &HeldWsFrame) -> El<App> {
    let id = frame.id;
    let hex = app.intercept.ws.draft_mode(id) == PayloadViewMode::Hex;
    let tabs = ui::segmented("intercept-ws-view", "Payload encoding", ["Text", "Hex"])
        .selected(Some(usize::from(hex)))
        .on_select(move |s: &mut App, _, i| {
            s.intercept.view_open = false;
            let mode = if i == 1 {
                PayloadViewMode::Hex
            } else {
                PayloadViewMode::Text
            };
            super::ws::switch_mode(s, id, mode);
        })
        .fold(size, app.intercept.view_open, |s: &mut App, open| {
            s.intercept.view_open = open;
        })
        .build(cx);
    col()
        .key("intercept-message")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "intercept-editor-head",
            "Frame",
            [tabs],
        ))
        .child(super::ws::editor(app, cx, frame))
}

/// The editor of the shown message: its compact row of views over the message.
pub fn editor(app: &App, cx: &Cx, size: Size) -> El<App> {
    let s = &app.intercept;
    match shown(s) {
        Some(Entry::Http(_)) => match s.queue.selected_held() {
            Some(held) => http_editor(app, cx, size, held),
            None => el(),
        },
        Some(Entry::Ws(_)) => match s.ws.selected_frame() {
            Some(frame) => ws_editor(app, cx, size, frame),
            None => el(),
        },
        None => el(),
    }
}

/// The selected held message as its editor shows it (the draft, if edited), for find and
/// replace.
pub(crate) fn find_held(app: &App) -> Option<&str> {
    let q = &app.intercept.queue;
    let Some(Entry::Http(_)) = shown(&app.intercept) else {
        return None;
    };
    let held = q.selected_held()?;
    Some(q.drafts.get(&held.item.id).unwrap_or(&held.text))
}

/// Find and replace's change of the held message: what an edit in its editor does.
pub(crate) fn find_set_held(app: &mut App, text: &str) {
    let Some(Entry::Http(id)) = shown(&app.intercept) else {
        return;
    };
    set_draft(app, id, text.to_string());
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use penta_proxy::HeldRequest;

    fn held(
        phase: InterceptPhase,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> PendingIntercept {
        let mut list = HeaderList::new();
        for (n, v) in headers {
            list.push(*n, *v);
        }
        let bytes = body.unwrap_or_default();
        PendingIntercept {
            id: 7,
            phase,
            method: "POST".to_string(),
            scheme: "http".to_string(),
            host: "shop.example:80".to_string(),
            path: "/rest/login?next=/".to_string(),
            status_code: (phase == InterceptPhase::Response).then_some(200),
            headers: list,
            body_b64: encode_body_b64(bytes),
            body_text: std::str::from_utf8(bytes).ok().map(str::to_string),
            http_version: "HTTP/1.1".to_string(),
            held_at_ms: 0,
            request: None,
        }
    }

    fn modify(
        r: InterceptResolution,
    ) -> (
        Option<String>,
        Option<String>,
        Option<u16>,
        HeaderList,
        Option<String>,
        bool,
    ) {
        match r {
            InterceptResolution::Modify {
                method,
                path,
                status_code,
                headers,
                body_b64,
                intercept_response,
            } => (
                method,
                path,
                status_code,
                headers,
                body_b64,
                intercept_response,
            ),
            other => panic!("not a modify: {other:?}"),
        }
    }

    #[test]
    fn unedited_text_forwards_unchanged() {
        let item = held(
            InterceptPhase::Request,
            &[
                ("Host", "shop.example"),
                ("Content-Type", "application/json"),
            ],
            Some(b"{\"a\":1}"),
        );
        let text = message_text(&item);
        assert_eq!(
            text,
            "POST /rest/login?next=/ HTTP/1.1\nHost: shop.example\nContent-Type: application/json\n\n{\"a\":1}"
        );
        assert_eq!(
            resolution_for(&item, None, false),
            Ok(InterceptResolution::FORWARD)
        );
        assert_eq!(
            resolution_for(&item, Some(&text), true),
            Ok(InterceptResolution::Forward {
                intercept_response: true
            })
        );
    }

    #[test]
    fn a_request_without_host_gets_one_from_the_target() {
        let item = held(InterceptPhase::Request, &[("Accept", "*/*")], Some(b""));
        assert_eq!(
            message_text(&item),
            "POST /rest/login?next=/ HTTP/1.1\nHost: shop.example:80\nAccept: */*\n\n"
        );
    }

    #[test]
    fn an_edited_request_round_trips_into_a_modify() {
        let item = held(
            InterceptPhase::Request,
            &[("Host", "shop.example")],
            Some(b""),
        );
        let edited = "PUT /admin HTTP/1.1\r\nHost: shop.example\r\nReferer: http://shop.example:80/a\r\n\r\nline 1\r\n\r\nline 3";
        let (method, path, status, headers, body, hold) =
            modify(resolution_for(&item, Some(edited), true).unwrap());
        assert_eq!(method.as_deref(), Some("PUT"));
        assert_eq!(path.as_deref(), Some("/admin"));
        assert_eq!(status, None);
        assert!(hold);
        assert_eq!(headers.get("referer"), Some("http://shop.example:80/a"));
        assert_eq!(headers.len(), 2);
        let body = decode_body_b64(&body.unwrap()).unwrap();
        assert_eq!(body, b"line 1\r\n\r\nline 3");
    }

    #[test]
    fn an_edit_of_the_head_alone_keeps_the_held_body() {
        let item = held(
            InterceptPhase::Request,
            &[("Host", "shop.example")],
            Some(b"a\r\nb"),
        );
        // The editor shows the body with LF line breaks: that is not an edit of the body.
        let edited = "POST /rest/login?next=/ HTTP/1.1\nHost: shop.example\nX-Debug: 1\n\na\nb";
        let (_, _, _, headers, body, _) =
            modify(resolution_for(&item, Some(edited), false).unwrap());
        assert_eq!(headers.get("x-debug"), Some("1"));
        assert_eq!(body, None);
        let emptied = "POST /rest/login?next=/ HTTP/1.1\nHost: shop.example\n\n";
        let (_, _, _, _, body, _) = modify(resolution_for(&item, Some(emptied), false).unwrap());
        assert_eq!(body.as_deref(), Some(""));
    }

    #[test]
    fn a_binary_body_goes_unchanged_and_cannot_be_typed_over() {
        let item = held(
            InterceptPhase::Request,
            &[("Host", "shop.example")],
            Some(&[0xff, 0xfe, 0]),
        );
        assert_eq!(item.body_text, None);
        let text = message_text(&item);
        assert!(text.ends_with("\n\n"), "{text:?}");
        let edited = text.replace("Host: shop.example", "Host: shop.example\nX-A: b");
        let (_, _, _, headers, body, _) =
            modify(resolution_for(&item, Some(&edited), false).unwrap());
        assert_eq!(headers.get("x-a"), Some("b"));
        assert_eq!(body, None);
        let typed = format!("{text}abc");
        assert!(
            resolution_for(&item, Some(&typed), false)
                .unwrap_err()
                .contains("binary")
        );
    }

    #[test]
    fn a_held_response_edits_its_status_and_shows_its_request() {
        let mut item = held(
            InterceptPhase::Response,
            &[
                ("Content-Type", "text/plain"),
                ("Set-Cookie", "a=b; Path=/"),
            ],
            Some(b"ok"),
        );
        let mut sent = HeaderList::new();
        sent.push("Host", "shop.example");
        item.request = Some(HeldRequest {
            headers: sent,
            body_b64: encode_body_b64(&[0, 1]),
            body_text: None,
            was_held: true,
        });
        assert_eq!(
            message_text(&item),
            "HTTP/1.1 200 OK\nContent-Type: text/plain\nSet-Cookie: a=b; Path=/\n\nok"
        );
        assert_eq!(
            sent_request_text(&item).unwrap(),
            "POST /rest/login?next=/ HTTP/1.1\nHost: shop.example\n\n[Binary body, 2 bytes]"
        );
        let edited = "HTTP/1.1 403 Forbidden\nContent-Type: text/plain\n\nno";
        let (method, path, status, headers, body, _) =
            modify(resolution_for(&item, Some(edited), false).unwrap());
        assert_eq!((method, path, status), (None, None, Some(403)));
        assert_eq!(headers.len(), 1);
        assert_eq!(decode_body_b64(&body.unwrap()).unwrap(), b"no");
    }

    #[test]
    fn a_broken_edit_is_an_error() {
        let item = held(
            InterceptPhase::Request,
            &[("Host", "shop.example")],
            Some(b""),
        );
        assert!(resolution_for(&item, Some("not http"), false).is_err());
        let response = held(InterceptPhase::Response, &[], Some(b""));
        assert!(resolution_for(&response, Some("HTTP/1.1 OK\n\n"), false).is_err());
    }

    #[test]
    fn an_edit_aimed_elsewhere_is_named_before_forward() {
        let item = held(
            InterceptPhase::Request,
            &[("Host", "shop.example")],
            Some(b""),
        );
        let ok = |d: &str| target_error(&item, d);
        assert_eq!(ok("GET /x HTTP/1.1\nHost: shop.example\n\n"), None);
        assert_eq!(
            ok("GET http://SHOP.example/x HTTP/1.1\nHost: shop.example\n\n"),
            None
        );
        assert_eq!(ok("GET /x HTTP/1.1\nHost: shop.example:80\n\n"), None);
        let url = ok("GET https://shop.example/x HTTP/1.1\nHost: shop.example\n\n").unwrap();
        assert!(url.contains("points it at https://shop.example/x"), "{url}");
        let host = ok("GET /x HTTP/1.1\nHost: evil.example\n\n").unwrap();
        assert!(host.contains("Host: evil.example"), "{host}");
        assert!(ok("GET /x HTTP/1.1\nHost: a\nHost: b\n\n").is_some());
        assert!(
            resolution_for(
                &item,
                Some("GET /x HTTP/1.1\nHost: evil.example\n\n"),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn the_tools_get_the_held_body_only_while_it_is_unedited_or_binary() {
        let item = held(
            InterceptPhase::Request,
            &[("Host", "shop.example")],
            Some(b"{\"a\":1}"),
        );
        let text = message_text(&item);
        assert_eq!(held_body_bytes(&item, &text), Some(b"{\"a\":1}".to_vec()));
        let edited = text.replace("{\"a\":1}", "{\"a\":2}");
        assert_eq!(held_body_bytes(&item, &edited), None);
        let binary = held(
            InterceptPhase::Request,
            &[("Host", "shop.example")],
            Some(&[0xff, 0x00, 0xfe]),
        );
        assert_eq!(
            held_body_bytes(&binary, &message_text(&binary)),
            Some(vec![0xff, 0x00, 0xfe])
        );
    }

    #[test]
    fn the_selection_stays_then_moves_to_the_next_held() {
        assert_eq!(next_selected_id(&[], &[3, 4], None), Some(3));
        assert_eq!(next_selected_id(&[3, 4], &[3, 4, 5], Some(4)), Some(4));
        assert_eq!(next_selected_id(&[3, 4, 5], &[3, 5, 6], Some(4)), Some(5));
        assert_eq!(next_selected_id(&[3, 4, 5], &[3, 4], Some(5)), Some(4));
        assert_eq!(next_selected_id(&[3, 4], &[9], Some(4)), Some(9));
        assert_eq!(next_selected_id(&[3], &[], Some(3)), None);
    }
}

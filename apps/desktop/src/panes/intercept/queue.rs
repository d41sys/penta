//! The Queue sub-tab: the held messages on top, oldest first, and the selected one below in
//! an editor (`HeldList` and `InterceptEditor` of `InterceptPane.tsx`). Forward sends the edit
//! (or the message unchanged), Drop answers the client with Penta's 502 page.

use std::collections::HashMap;

use penta_core::HeaderList;
use penta_proxy::{
    InterceptPhase, InterceptResolution, PendingIntercept, QuickExclusion, decode_body_b64,
    encode_body_b64, path_extension,
};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, KeyEvent, Role, col, el, list, row};

use super::{
    W, bar, cell, clock, code, control_w, data, empty, fit, hint, table_head, table_row, words,
};
use crate::App;
use crate::http_text::{RawRequest, parse_request, parse_response, request_text, response_text};
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space, text as role};

/// A held message and its editor text, made once when it arrives.
pub struct Held {
    pub item: PendingIntercept,
    /// The text the editor starts from.
    text: String,
    /// For a held response, the request it answers as it went upstream.
    sent: Option<String>,
}

#[derive(Default)]
pub struct State {
    /// The held messages, by id (oldest first).
    pub items: Vec<Held>,
    pub selected: Option<u64>,
    /// Edits of held messages, kept while another one is shown, until it is resolved.
    drafts: HashMap<u64, String>,
    /// A forward, drop, quick exclusion or bulk action is in flight.
    busy: bool,
}

impl State {
    fn selected_held(&self) -> Option<&Held> {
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
    s.held = s.queue.items.len();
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

/// "Skip this host" / "Skip .ext": an exclude rule on top, saved, and the message forwarded.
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

/// The ⌘⇧F and ⌘⇧X shortcuts: they act while the Intercept queue is the one shown.
pub fn shortcut(app: &mut App, drop: bool) {
    if !app.pane_visible(Pane::Intercept) || app.intercept.tab != super::Tab::Queue {
        return;
    }
    if drop {
        drop_selected(app);
    } else {
        forward(app);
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

fn select(app: &mut App, act: &mut Act, id: u64) {
    app.intercept.queue.selected = Some(id);
    act.scroll_into_view(row_key(id));
}

/// Up, Down, Home and End walk the queue (`steppedSelection`).
fn step(app: &mut App, act: &mut Act, ev: &KeyEvent) -> bool {
    let m = ev.mods;
    if m.cmd || m.alt || m.ctrl || m.shift {
        return false;
    }
    let q = &app.intercept.queue;
    let Some(last) = q.items.len().checked_sub(1) else {
        return false;
    };
    let at = q
        .selected
        .and_then(|id| q.items.iter().position(|h| h.item.id == id));
    let to = match ev.key.as_str() {
        "ArrowDown" => at.map_or(0, |p| (p + 1).min(last)),
        "ArrowUp" => at.map_or(last, |p| p.saturating_sub(1)),
        "Home" => 0,
        "End" => last,
        _ => return false,
    };
    if let Some(id) = q.items.get(to).map(|h| h.item.id) {
        select(app, act, id);
    }
    true
}

fn row_key(id: u64) -> String {
    format!("intercept-queue:r{id}")
}

/// The list's columns (`.icp-row`): Host takes 0.6 and Path 1 of what the fixed ones leave.
/// The id and the time leave as the pane narrows.
fn columns(ink: &grid::Ink, size: Size) -> Vec<(&'static str, &'static str, W)> {
    let mut cols = Vec::new();
    if size == Size::Wide {
        cols.push(("id", "#", "999"));
    }
    if size != Size::Compact {
        cols.push(("time", "Time", "00:00:00"));
    }
    cols.extend([
        ("phase", "Phase", "Response 200"),
        ("method", "Method", "OPTIONS"),
    ]);
    let mut out: Vec<(&str, &str, W)> = cols
        .into_iter()
        .enumerate()
        .map(|(i, (id, title, widest))| (id, title, fit(ink, i, widest)))
        .collect();
    out.push(("host", "Host", W::Share(0.6)));
    out.push(("path", "Path", W::Share(1.0)));
    out
}

fn queue_row(app: &App, cx: &Cx, pos: usize) -> El<App> {
    let t = cx.theme();
    let c = &t.colors;
    let ink = grid::Ink::of(t);
    let size = app.pane_size(cx, Pane::Intercept);
    let Some(held) = app.intercept.queue.items.get(pos) else {
        return el();
    };
    let item = &held.item;
    let id = item.id;
    let chosen = app.intercept.queue.selected == Some(id);
    let phase = match (item.phase, item.status_code) {
        (InterceptPhase::Response, Some(code)) => format!("Response {code}"),
        (InterceptPhase::Response, None) => "Response".to_string(),
        (InterceptPhase::Request, _) => "Request".to_string(),
    };
    let ink_of = if chosen { c.text_strong } else { c.text_body };
    let cells = columns(&ink, size)
        .into_iter()
        .enumerate()
        .map(|(i, (col, _, w))| {
            let inner = match col {
                "id" => data(&ink, id.to_string(), c.text_muted),
                "time" => data(&ink, clock(item.held_at_ms), c.text_muted),
                "phase" => words(&ink, phase.clone(), ink_of),
                "method" => role::method(t, &item.method).tooltip(item.method.clone()),
                "host" => data(&ink, item.host.clone(), ink_of),
                _ => data(&ink, item.path.clone(), ink_of),
            };
            cell(&ink, i, w, inner.key(format!("intercept-r{id}-{col}")))
        })
        .collect::<Vec<_>>();
    table_row(row_key(id), &ink, chosen, cells)
        .role(Role::Option)
        .label(format!(
            "{phase} {id}: {} {}",
            item.method,
            full_target(item)
        ))
        .on_press_with(move |s: &mut App, a| {
            select(s, a, id);
            a.focus("intercept-queue");
        })
}

/// The height the list takes: its bar, head and rows, at most 38 % of the body (`.icp-queue`).
fn queue_height(app: &App, cx: &Cx) -> f32 {
    let tk = Tokens::of(cx.theme());
    let body = crate::shell::pane_body_size(app, cx, Pane::Intercept).map_or(0.0, |(_, h)| h);
    let rows = app.intercept.queue.items.len() as f32;
    let bar = tk.control_h + 2.0 * space::SM;
    let natural = bar + tk.row_h * (rows + 1.0) + 1.0;
    natural.min(body * 0.38).max(bar + tk.row_h * 2.0)
}

fn held_list(app: &App, cx: &Cx, height: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let q = &app.intercept.queue;
    let top = bar(
        "intercept-queue-bar",
        cx,
        hint(
            "intercept-count",
            format!("{} held", app.intercept.held),
            cx,
        )
        .role(Role::Status),
        [
            ui::button(cx, "intercept-forward-all", "Forward all", Kind::Ghost)
                .disabled(q.busy)
                .on_press(|s: &mut App, _| resolve_all(s, false))
                .build(cx),
            ui::button(cx, "intercept-drop-all", "Drop all", Kind::Ghost)
                .disabled(q.busy)
                .on_press(|s: &mut App, _| resolve_all(s, true))
                .build(cx),
        ],
    );
    let cols: Vec<(&str, W)> = columns(&ink, size)
        .into_iter()
        .map(|(_, title, w)| (title, w))
        .collect();
    let ids: Vec<u64> = q.items.iter().map(|h| h.item.id).collect();
    let rows = list(
        "intercept-queue-rows",
        ids.len(),
        move |i| row_key(ids.get(i).copied().unwrap_or_default()),
        queue_row,
    )
    .w_full();
    col()
        .key("intercept-queue-box")
        .w_full()
        .h(height)
        .shrink(0.0)
        .child(top)
        .child(table_head("intercept-queue-head", cx, &ink, &cols))
        .child(
            col()
                .key("intercept-queue")
                .role(Role::ListBox)
                .label("Held messages")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .focusable()
                // The selected row is where the keys act (`.icp-list { outline: none }`).
                .focus_ring(weft::Color::TRANSPARENT)
                .on_key_with(step)
                .child(rows),
        )
}

/// The actions over the message (`.icp-actions`): Forward, then the quieter ones; what does not
/// fit leaves for "More", the quick rules first.
fn actions(app: &App, cx: &Cx, item: &PendingIntercept, target_err: bool) -> El<App> {
    let t = cx.theme();
    let busy = app.intercept.queue.busy;
    let id = item.id;
    let request = item.phase == InterceptPhase::Request;
    let mut tb =
        ui::toolbar("intercept-editor-bar", app.pane_width(cx, Pane::Intercept)).start(Item::new(
            ui::button(cx, "intercept-forward", "Forward", Kind::Primary)
                .icon(Builtin::Play)
                .disabled(busy || target_err)
                .on_press(|s: &mut App, _| forward(s))
                .build(cx)
                .tooltip("Forward (⌘⇧F), with your edits"),
            control_w(t, "Forward", true),
        ));
    if request {
        tb = tb.start(
            Item::new(
                ui::button(
                    cx,
                    "intercept-forward-hold",
                    "Forward, hold response",
                    Kind::Quiet,
                )
                .disabled(busy || target_err)
                .on_press(|s: &mut App, _| forward_selected(s, true))
                .build(cx)
                .tooltip(
                    "Forward, then hold the response to this request even when Responses is off",
                ),
                control_w(t, "Forward, hold response", false),
            )
            .fold(
                4,
                MenuOption::new("Forward, hold response")
                    .disabled(busy || target_err)
                    .on_press(|s: &mut App, _| forward_selected(s, true)),
            ),
        );
    }
    tb = tb.start(Item::new(
        ui::button(cx, "intercept-drop", "Drop", Kind::Danger)
            .icon(Builtin::CircleX)
            .disabled(busy)
            .on_press(|s: &mut App, _| drop_selected(s))
            .build(cx)
            .tooltip(
                "Drop (⌘⇧X): the client gets a 502 page from Penta Intercept; History marks it dropped",
            ),
        control_w(t, "Drop", true),
    ));
    if request {
        tb = tb.end(
            Item::new(
                ui::button(cx, "intercept-repeater", "Repeater", Kind::Ghost)
                    .icon(Builtin::ArrowUpRight)
                    .disabled(busy)
                    .on_press(to_repeater)
                    .build(cx),
                control_w(t, "Repeater", true),
            )
            .fold(
                3,
                MenuOption::new("Repeater")
                    .disabled(busy)
                    .on_press(to_repeater),
            ),
        );
    }
    tb = tb.end(
        Item::new(
            ui::button(cx, "intercept-skip-host", "Skip this host", Kind::Ghost)
                .disabled(busy)
                .on_press(move |s: &mut App, _| quick_exclude(s, id, QuickExclusion::Host))
                .build(cx)
                .tooltip("Add an exclude rule for this host and forward"),
            control_w(t, "Skip this host", false),
        )
        .fold(
            2,
            MenuOption::new("Skip this host")
                .disabled(busy)
                .on_press(move |s: &mut App, _| quick_exclude(s, id, QuickExclusion::Host)),
        ),
    );
    if let Some(ext) = path_extension(&item.path) {
        let words = format!("Skip .{ext}");
        tb = tb.end(
            Item::new(
                ui::button(cx, "intercept-skip-ext", &words, Kind::Ghost)
                    .disabled(busy)
                    .on_press(move |s: &mut App, _| {
                        quick_exclude(s, id, QuickExclusion::Extension);
                    })
                    .build(cx)
                    .tooltip(format!("Add an exclude rule for .{ext} files and forward")),
                control_w(t, &words, false),
            )
            .fold(
                1,
                MenuOption::new(words)
                    .disabled(busy)
                    .on_press(move |s: &mut App, _| {
                        quick_exclude(s, id, QuickExclusion::Extension);
                    }),
            ),
        );
    }
    tb.build(app, cx)
}

/// A one-line note under the message, on the inset.
fn note(cx: &Cx, key: &str, words: String, color: weft::Color) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .child(hint(key, words, cx).color(color))
}

fn editor(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let c = &t.colors;
    let q = &app.intercept.queue;
    let Some(held) = q.selected_held() else {
        return el();
    };
    let item = &held.item;
    let id = item.id;
    let draft = q.drafts.get(&id);
    let request = item.phase == InterceptPhase::Request;
    let target_err = draft.and_then(|d| target_error(item, d));

    let url = full_target(item);
    let target = row()
        .key("intercept-target")
        .w_full()
        .h(tk.row_h)
        .shrink(0.0)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::data(t, item.method.clone())
                .key("intercept-target-method")
                .color(c.text_strong)
                .weight(ui::tokens::SEMIBOLD)
                .shrink(0.0),
        )
        .child(
            role::data_muted(t, url.clone())
                .key("intercept-target-url")
                .tooltip(url)
                .w(0.0)
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            role::data_muted(t, version(item).to_string())
                .key("intercept-target-version")
                .shrink(0.0),
        );

    let phase = if request { "request" } else { "response" };
    let source = draft.unwrap_or(&held.text);
    let mut message = col()
        .key("intercept-editor-text")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::code_editor(
            cx,
            "intercept-editor",
            code(
                "intercept-editor",
                format!("Raw intercepted {phase} {id}"),
                source,
                "http",
            )
            .read_only(false)
            .on_change(move |s: &mut App, _, text: String| set_draft(s, id, text)),
        ));
    if let Some(e) = target_err.clone() {
        message = message.child(note(cx, "intercept-target-error", e, c.danger).role(Role::Alert));
    }
    if item.body_text.is_none() {
        message = message.child(note(
            cx,
            "intercept-binary-note",
            format!(
                "Binary body, {} bytes. Edit only the start line and headers; the bytes are forwarded unchanged.",
                body_len(&item.body_b64)
            ),
            c.text_muted,
        ));
    }

    let body = match &held.sent {
        Some(sent) => {
            let badge =
                item.request.as_ref().is_some_and(|r| r.was_held).then(|| {
                    ui::tag(cx, "held by you", Tone::Neutral).key("intercept-held-by-you")
                });
            let sent_side = col()
                .key("intercept-sent")
                .role(Role::Region)
                .label(format!("Request answered by {id}"))
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .child(ui::section_header(
                    cx,
                    "intercept-sent-label",
                    "Request sent",
                    badge,
                ))
                .child(ui::code_editor(
                    cx,
                    "intercept-sent-request",
                    code(
                        "intercept-sent-request",
                        format!("Request answered by {id}"),
                        sent,
                        "http",
                    ),
                ));
            let held_side = col()
                .key("intercept-held")
                .role(Role::Region)
                .label(format!("Held response {id}"))
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .child(ui::section_header(
                    cx,
                    "intercept-held-label",
                    "Response, editable",
                    None,
                ))
                .child(message);
            let pair = if size == Size::Compact {
                col()
                    .child(sent_side.w_full().h(0.0))
                    .child(ui::divider(t))
                    .child(held_side.w_full().h(0.0))
            } else {
                row()
                    .child(sent_side.h_full())
                    .child(ui::vdivider(t))
                    .child(held_side.h_full())
            };
            pair.key("intercept-pair").w_full().grow(1.0).h(0.0)
        }
        None => message,
    };
    col()
        .key("intercept-message")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(actions(app, cx, item, target_err.is_some()))
        .child(ui::divider(t))
        .child(target)
        .child(ui::divider(t))
        .child(body)
}

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    if app.intercept.queue.items.is_empty() {
        let (title, words) = if app.proxy_addr.is_none() {
            (
                "Proxy is off",
                "Start the proxy from the header, then turn Intercept on to hold messages here.",
            )
        } else if app.intercept.settings.enabled {
            (
                "Waiting for matching messages",
                "Requests and responses that match your rules stack here, oldest first, until you forward or drop them.",
            )
        } else {
            (
                "Intercept is off",
                "Turn Intercept on, then browse through the proxy. Requests and Responses choose what it holds.",
            )
        };
        return empty("intercept-empty", title, words, cx);
    }
    let t = cx.theme();
    col()
        .key("intercept-queue-pane")
        .w_full()
        .h_full()
        .child(held_list(app, cx, queue_height(app, cx), size))
        .child(ui::divider(t))
        .child(editor(app, cx, size))
}

/// The selected held message as its editor shows it (the draft, if edited), for find and
/// replace.
pub(crate) fn find_held(app: &App) -> Option<&str> {
    let q = &app.intercept.queue;
    let held = q.selected_held()?;
    Some(q.drafts.get(&held.item.id).unwrap_or(&held.text))
}

/// Find and replace's change of the held message: what an edit in its editor does.
pub(crate) fn find_set_held(app: &mut App, text: &str) {
    if let Some(id) = app.intercept.queue.selected_held().map(|h| h.item.id) {
        set_draft(app, id, text.to_string());
    }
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
    fn the_selection_stays_then_moves_to_the_next_held() {
        assert_eq!(next_selected_id(&[], &[3, 4], None), Some(3));
        assert_eq!(next_selected_id(&[3, 4], &[3, 4, 5], Some(4)), Some(4));
        assert_eq!(next_selected_id(&[3, 4, 5], &[3, 5, 6], Some(4)), Some(5));
        assert_eq!(next_selected_id(&[3, 4, 5], &[3, 4], Some(5)), Some(4));
        assert_eq!(next_selected_id(&[3, 4], &[9], Some(4)), Some(9));
        assert_eq!(next_selected_id(&[3], &[], Some(3)), None);
    }
}

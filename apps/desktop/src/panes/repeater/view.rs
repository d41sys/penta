//! The Repeater body: the request tabs (the pane's documents), the target and send controls,
//! then the shared message pair ([`pair`]): the request as its editable half and the response
//! as its read half, side by side and one over the other in a narrow pane. New tab and From
//! cURL are the island header's actions.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use proxy::replay::{HttpVersion, RedirectStop};
use weft::kit::{ContextMenuModel, MenuOption};
use weft::{Act, Align, Cx, El, Shortcuts, col, el, wrap_row};

use super::wire::{content_length_mismatch, fill, length_mismatch, origin_of, unedited_bytes};
use super::{
    Hop, Restored, SAVE_DELAY, Sent, Tab, dialog, flush, preview, prove, race, send, set_tags,
    set_text, show_hop, strip,
};
use crate::App;
use crate::http_text::{head_and_body, response_text};
use crate::panes::Pane;
use crate::panes::editor::pair::{Half, Pair, Status, Which, failed_words};
use crate::panes::editor::view::{DetailView, SideView};
use crate::panes::editor::{self, tags};
use crate::panes::message::{self, MenuKind, Message};
use ui::{self, Kind, Tokens, space};

fn version_text(v: Option<HttpVersion>) -> &'static str {
    match v {
        Some(HttpVersion::Http2) => "HTTP/2",
        _ => "HTTP/1.1",
    }
}

/// The note in the response's status line about where the chain stopped.
fn chain_note(sent: &Sent) -> Option<String> {
    match sent.stop {
        RedirectStop::Failed if !sent.hops.is_empty() => Some(crate::i18n::format(
            "repeater.chain.failed",
            &[("error", &error_words(sent))],
        )),
        RedirectStop::CrossHost => Some(crate::i18n::text("repeater.chain.cross_host")),
        RedirectStop::OutOfScope => Some(crate::i18n::text("repeater.chain.out_of_scope")),
        RedirectStop::HopLimit => Some(crate::i18n::text("repeater.chain.limit")),
        RedirectStop::InvalidLocation => Some(crate::i18n::text("repeater.chain.bad_location")),
        _ => None,
    }
}

/// The send's error as it was stored.
fn error_words(sent: &Sent) -> String {
    sent.error
        .clone()
        .unwrap_or_else(|| crate::i18n::text("repeater.unknown_error"))
}

/// `host/path?query` of a hop's URL (`hopPath`).
fn hop_path(url: &str) -> &str {
    url.split_once("://").map_or(url, |(_, rest)| rest)
}

/// `1,234 B`.
fn bytes(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    format!("{out} B")
}

/// What the response half shows.
enum Shown {
    Empty,
    /// A send still being read back from History.
    Reading,
    /// The send failed before any response: its error.
    Failed(String),
    /// A response History no longer holds.
    Missing(u16, i64),
    Live(Arc<Hop>),
}

fn shown_response(tab: &Tab) -> Shown {
    let Some(sent) = tab.shown() else {
        return Shown::Empty;
    };
    let Some(hop) = tab.shown_hop() else {
        return Shown::Failed(error_words(sent));
    };
    match hop.restored {
        Restored::Pending => Shown::Reading,
        Restored::Missing => Shown::Missing(hop.status, hop.traffic_id),
        Restored::Live => Shown::Live(Arc::clone(hop)),
    }
}

/// The response as the pair lays it out. `unpack` off shows a compressed body as it came, not
/// decoded; a body that is not text is a size note in the text views and bytes in Hex.
fn laid_out(hop: &Hop, unpack: bool) -> DetailView {
    let packed = !unpack && hop.headers.get("content-encoding").is_some();
    let binary = if packed {
        std::str::from_utf8(&hop.body).is_err()
    } else {
        hop.body_text.is_empty() && !hop.body.is_empty()
    };
    let body = match (binary, packed) {
        (true, _) => String::new(),
        (false, true) => String::from_utf8_lossy(&hop.body).into_owned(),
        (false, false) => hop.body_text.clone(),
    };
    let text = response_text(hop.status, version_text(hop.version), &hop.headers, &body);
    DetailView {
        request: SideView::default(),
        response: SideView {
            body: Arc::clone(&hop.body),
            ..SideView::new(&text, &hop.body, binary)
        },
    }
}

/// The shown hop's views, laid out once per hop and setting: kept until another is shown.
fn views(app: &App, hop: &Arc<Hop>, unpack: bool) -> (Arc<DetailView>, u64) {
    let mut h = DefaultHasher::new();
    // A restored hop is a new `Arc` (`Arc::make_mut`), so its address names its content.
    (
        Arc::as_ptr(hop) as usize,
        unpack,
        hop.traffic_id,
        hop.body_len,
    )
        .hash(&mut h);
    let rev = h.finish();
    let mut cache = app.repeater.shown.borrow_mut();
    if let Some((have, view)) = cache.as_ref()
        && *have == rev
    {
        return (Arc::clone(view), rev);
    }
    let view = Arc::new(laid_out(hop, unpack));
    *cache = Some((rev, Arc::clone(&view)));
    (view, rev)
}

/// The response's status line: its code and then its time, protocol, size and connection.
fn response_status(tab: &Tab, shown: &Shown) -> Status {
    match shown {
        Shown::Live(hop) => {
            let mut facts = vec![
                format!("{} ms", hop.duration_ms),
                version_text(hop.version).to_string(),
                bytes(hop.body_len),
            ];
            if let Some(reused) = hop.reused {
                facts.push(crate::i18n::text(if reused {
                    "repeater.response.reused"
                } else {
                    "repeater.response.new_connection"
                }));
            }
            let sent = tab.shown();
            if let Some(sent) = sent.filter(|s| s.hops.len() > 1) {
                let total: u64 = sent.hops.iter().map(|h| h.duration_ms).sum();
                facts.push(crate::i18n::format(
                    "repeater.response.chain_time",
                    &[("ms", &total)],
                ));
            }
            Status {
                code: Some(hop.status),
                facts,
                note: sent.and_then(chain_note),
            }
        }
        Shown::Missing(status, _) => Status {
            code: Some(*status),
            facts: Vec::new(),
            note: Some(crate::i18n::text("repeater.response.gone_note")),
        },
        Shown::Failed(_) => Status {
            code: None,
            facts: Vec::new(),
            note: Some(crate::i18n::text("repeater.response.failed_note")),
        },
        Shown::Reading | Shown::Empty => Status::default(),
    }
}

/// A request with tags as the message menu takes it once it was sent: the History record of
/// `hop`, which holds what went out, read when an item needs it.
fn recorded(hop: &Hop) -> Message {
    let mut msg = Message::from_raw(&hop.url, String::new(), None, "Repeater");
    msg.method = hop.method.clone();
    msg.record = Some(hop.traffic_id);
    msg
}

/// The tab's request as the message menu takes it. It is a History record only while it
/// reads as the shown send sent it. Every tool gets the request with its tags run, never the
/// tags: `Err` says why they cannot.
pub(super) fn request_message(tab: &Tab) -> Result<Message, String> {
    let sent = tab
        .shown()
        .filter(|s| tab.holds(s))
        .and_then(|s| s.hops.first());
    if tab.tags {
        if let Some(hop) = sent {
            return Ok(recorded(hop));
        }
        let prepared = tab.draft().prepare()?;
        let (head, body) = prepared.sent();
        let text = format!("{head}\r\n\r\n{}", String::from_utf8_lossy(body));
        let mut msg = Message::from_raw(&prepared.request.url, text, None, "Repeater");
        msg.request_body = Some(body.to_vec());
        return Ok(msg);
    }
    let url = match sent {
        Some(hop) => hop.url.clone(),
        None => {
            let path = tab.text.split_whitespace().nth(1).unwrap_or("/");
            match path.contains("://") {
                true => path.to_string(),
                false => format!("{}{path}", origin_of(&tab.target)),
            }
        }
    };
    let mut msg = Message::from_raw(&url, tab.text.clone(), None, "Repeater");
    msg.record = sent.map(|hop| hop.traffic_id);
    msg.request_body = unedited_bytes(&tab.text, tab.held.as_ref());
    Ok(msg)
}

/// The items of the request's message menu. With a tag that cannot run there is no request to
/// hand on, only the dialog that says why.
fn request_menu(app: &App, cx: &Cx, tab: &Tab) -> Vec<MenuOption<App>> {
    match request_message(tab) {
        Ok(msg) => message::menu(app, cx, &msg, MenuKind::default()),
        Err(_) => vec![tags::preview_item(preview)],
    }
}

/// The shown `hop` of a send as the message menu takes it.
fn response_message(tab: &Tab, sent: &Sent, hop: &Hop) -> Message {
    if sent.tags {
        return recorded(hop);
    }
    let mut msg = Message::from_raw(
        &hop.url,
        sent.raw.clone(),
        Some(response_text(
            hop.status,
            version_text(hop.version),
            &hop.headers,
            &hop.body_text,
        )),
        "Repeater",
    );
    msg.method = hop.method.clone();
    msg.record = Some(hop.traffic_id);
    msg.request_body = unedited_bytes(&sent.raw, tab.held.as_ref());
    msg
}

const FIELD: &str = "repeater-request-edit:area";

/// What a menu of the request's strip reads the request from, and writes it with.
fn request_text(tab: &Tab) -> (editor::OnText, editor::decoded::Current) {
    let id = tab.id.clone();
    let shown = id.clone();
    let current: editor::decoded::Current = Arc::new(move |app: &App| {
        let tab = app.repeater.tab().filter(|tab| tab.id == shown)?;
        Some(tab.text.as_str())
    });
    let apply: editor::OnText = Arc::new(move |s: &mut App, _, t: String| {
        // The dialog may outlive the tab it was opened on.
        if s.repeater.tab().is_some_and(|tab| tab.id == id) {
            set_text(s, &t);
        }
    });
    (apply, current)
}

/// The request's Edit menu: Edit selection decoded, the conversions of the selection, a
/// Collaborator payload and the request edits; `with_tags`, what the Tags button opens too.
fn request_edits(app: &App, cx: &Cx, tab: &Tab, with_tags: bool) -> El<App> {
    const KEY: &str = "repeater-req-edit-menu";
    let items = if app.shell.overflow.as_deref() == Some(KEY) {
        let (apply, current) = request_text(tab);
        let mut items = editor::edit_menu(cx, &tab.text, FIELD, (&apply, &current), None);
        if with_tags {
            items.push(MenuOption::heading(app.text("tags.menu")));
            items.extend(tag_items(cx, tab));
        }
        items
    } else {
        Vec::new()
    };
    editor::edit_dropdown(app, cx, KEY, items)
}

/// A pane narrower than this has no room for the Tags button: the Edit menu holds its entries.
const TAGS_BUTTON_MIN_W: f32 = 320.0;

fn tag_items(cx: &Cx, tab: &Tab) -> Vec<MenuOption<App>> {
    let (apply, current) = request_text(tab);
    // A body shown as something else than its bytes is not text a tag could be in.
    let exact = tab.held.as_ref().is_some_and(|held| {
        held.bytes != held.text.as_bytes() && unedited_bytes(&tab.text, Some(held)).is_some()
    });
    let body = head_and_body(&tab.text).1.len();
    tags::menu(
        cx,
        tags::Tool {
            field: FIELD,
            text: &tab.text,
            on: tab.tags,
            exact_from: exact.then(|| tab.text.len() - body),
            round: |_, range| range,
            switch: set_tags,
            preview,
        },
        (&apply, &current),
    )
}

/// What the request's status line says of its tags and its length.
fn request_note(app: &App, tab: &Tab) -> Option<String> {
    let mismatch = |found: Option<(u64, usize)>| {
        let (declared, actual) = found?;
        Some(crate::i18n::format(
            "repeater.length_mismatch",
            &[("declared", &declared), ("actual", &actual)],
        ))
    };
    if !tab.tags {
        return (!tab.auto_length)
            .then(|| content_length_mismatch(&tab.text, tab.held.as_ref()))
            .and_then(mismatch)
            .or_else(|| tags::off_note(&tab.text));
    }
    // The tags run once for each text, not for each time the pane is drawn.
    let mut h = DefaultHasher::new();
    let held = tab.held.as_ref().map(|held| held.bytes.len());
    (&tab.id, &tab.text, tab.auto_length, held).hash(&mut h);
    let rev = h.finish();
    let mut cache = app.repeater.tag_note.borrow_mut();
    if let Some((have, note)) = cache.as_ref()
        && *have == rev
    {
        return note.clone();
    }
    let note = match fill(&tab.text, tab.held.as_ref(), !tab.auto_length) {
        Err(e) => Some(tags::say(&e)),
        Ok(filled) => (!tab.auto_length)
            .then(|| length_mismatch(&filled.head, filled.body.len()))
            .and_then(mismatch)
            .or_else(|| tags::on_note(filled.tags)),
    };
    *cache = Some((rev, note.clone()));
    note
}

fn request_half<'a>(app: &'a App, cx: &Cx, tab: &'a Tab, width: f32) -> Half<'a> {
    let narrow = width < TAGS_BUTTON_MIN_W;
    let half = Half::edit(
        &tab.text,
        &tab.id,
        |s: &mut App, _, t: String| set_text(s, &t),
        |app: &App| {
            app.repeater
                .tab()
                .map(|t| t.text.clone())
                .unwrap_or_default()
        },
    )
    .status(Status {
        code: None,
        facts: Vec::new(),
        note: request_note(app, tab),
    })
    .button(Some(request_edits(app, cx, tab, narrow)))
    .button((!narrow).then(|| tags::dropdown(app, cx, "repeater-req-tags", || tag_items(cx, tab))))
    .menu(
        &app.repeater.request_menu,
        |s| &mut s.repeater.request_menu,
        if app.repeater.request_menu.is_open() {
            request_menu(app, cx, tab)
        } else {
            Vec::new()
        },
    );
    match &tab.held {
        Some(held) => half.held_body(&held.text, &held.bytes),
        None => half,
    }
}

/// What the response well says while there is no message to show.
fn words(shown: &Shown) -> String {
    match shown {
        Shown::Empty | Shown::Live(_) => crate::i18n::text("repeater.response.empty"),
        Shown::Reading => crate::i18n::text("repeater.response.reading"),
        Shown::Failed(error) => failed_words(error),
        Shown::Missing(status, id) => {
            crate::i18n::format("repeater.response.gone", &[("status", status), ("id", id)])
        }
    }
}

fn response_half<'a>(
    app: &'a App,
    cx: &Cx,
    tab: &Tab,
    (shown, words): (&Shown, &'a str),
) -> Half<'a> {
    let r = &app.repeater;
    let status = response_status(tab, shown);
    let half = match shown {
        Shown::Live(hop) => {
            let (view, rev) = views(app, hop, tab.unpack);
            let half = Half::read(&view, Which::Response, rev, words)
                .marks(crate::shell::find::marks(app, Pane::Repeater, 1))
                .on_selection(cx.text("repeater.prove.selection"), prove::from_selection);
            let get: fn(&mut App) -> &mut ContextMenuModel = |s| &mut s.repeater.response_menu;
            // The message's menu is built only while it is open.
            match tab.shown().filter(|_| r.response_menu.is_open()) {
                Some(sent) => half.menu(
                    &r.response_menu,
                    get,
                    message::menu(
                        app,
                        cx,
                        &response_message(tab, sent, hop),
                        MenuKind::default(),
                    ),
                ),
                None => half.menu(&r.response_menu, get, Vec::new()),
            }
        }
        _ => Half::empty(words),
    };
    half.failed(matches!(shown, Shown::Failed(_)))
        .status(status)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let width = app.pane_width(cx, Pane::Repeater);
    let mut pane = col()
        .key("repeater-pane")
        .w_full()
        .h_full()
        .shortcuts(Shortcuts::new().bind("mod+enter", "repeater-send", |s: &mut App, _| send(s)))
        .child(strip::tab_strip(app, cx));
    if let Some(tab) = r.tab() {
        let shown = shown_response(tab);
        let words = words(&shown);
        let hops = tab
            .shown()
            .filter(|s| s.hops.len() > 1)
            .map(|s| hop_row(tab, s, cx));
        // The tab strip and the redirect chain come out of the split's height.
        let used = strip::strip_h(&tk)
            + if hops.is_some() {
                tk.control_h + 2.0 * space::SM
            } else {
                0.0
            };
        let pair = Pair::new("repeater", &r.pair, |s| &mut s.repeater.pair)
            .width(width)
            .request(request_half(app, cx, tab, width))
            .response(response_half(app, cx, tab, (&shown, &words)))
            .build(app, cx);
        let body = match &tab.race {
            Some(report) => ui::split(
                "repeater-race-split",
                cx.text("repeater.race.split"),
                &r.race_split,
                (width, app.body_box(cx, Pane::Repeater).1 - used),
            )
            .axis(ui::Axis::Vertical)
            .bounds(0.15, 0.8)
            .build(cx, race::part(report, cx), pair, |s| {
                &mut s.repeater.race_split
            }),
            None => pair,
        };
        pane = pane.children(hops).child(body.w_full().grow(1.0).h(0.0));
    }
    if let Some(command) = &r.curl {
        pane = pane.children(dialog::curl_dialog(command, cx));
    }
    if let Some(form) = &r.prove {
        pane = pane.children(prove::dialog(app, form, cx));
    }
    pane = pane.children(strip::reveal(app));
    if r.pending_save {
        // Keyed by the edit count, so each edit restarts the wait.
        pane = pane.child(
            el().key(format!("repeater-save-{}", r.edit_rev))
                .on_interval(SAVE_DELAY, flush),
        );
    }
    pane
}

/// The redirect chain of the shown send: one button per hop, the shown one selected.
fn hop_row(tab: &Tab, sent: &Sent, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let shown = tab.hop.unwrap_or(sent.hops.len().saturating_sub(1));
    let mut hops = wrap_row()
        .key("repeater-hops")
        .w_full()
        .gap(space::XS)
        .align(Align::Center);
    for (i, h) in sent.hops.iter().enumerate() {
        if i > 0 {
            hops = hops.child(ui::text::label(t, "→"));
        }
        hops = hops.child(
            ui::button(
                cx,
                &format!("repeater-hop-{i}"),
                &format!("{} {}", h.status, hop_path(&h.url)),
                Kind::Ghost,
            )
            .selected(i == shown)
            .on_press(move |s: &mut App, _| show_hop(s, i))
            .build(cx)
            .tooltip(format!("{} {}", h.method, h.url)),
        );
    }
    col()
        .w_full()
        .shrink(0.0)
        .child(hops.pad_xy(tk.inset, space::SM))
}

/// The shown response as find reads it, built when called: the lines the response's view
/// shows, one per line, so line `n` is the view's line `n`. `None` while no response is shown.
pub(crate) fn find_response(app: &App) -> Option<impl Fn() -> String + '_> {
    let tab = app.repeater.tab()?;
    let Shown::Live(hop) = shown_response(tab) else {
        return None;
    };
    let (view, _) = views(app, &hop, tab.unpack);
    let pair = &app.repeater.pair;
    Some(move || pair.find_text(Which::Response, &view))
}

/// Brings line `line` of [`find_response`]'s text into view.
pub(crate) fn find_reveal_response(_: &App, act: &mut Act, line: usize) {
    act.scroll_center_row("repeater-response-view-lines", line);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::HeaderList;
    use weft::Runtime;

    use super::*;
    use crate::panes::editor::view::Mode;
    use crate::panes::repeater::Load;

    #[test]
    fn labels() {
        assert_eq!(bytes(1234567), "1,234,567 B");
        assert_eq!(bytes(12), "12 B");
        assert_eq!(hop_path("https://a.test/x?y"), "a.test/x?y");
    }

    #[test]
    fn the_menus_hand_on_the_exact_bytes_of_an_unedited_body() {
        use crate::panes::repeater::wire::HeldBody;

        let raw = "POST /up HTTP/1.1\nHost: a.test\n\n[Binary body, 3 bytes]";
        let mut tab = Tab::new("t".into(), "T".into());
        tab.target = "https://a.test".into();
        tab.text = raw.into();
        tab.held = Some(HeldBody {
            text: "[Binary body, 3 bytes]".into(),
            bytes: vec![0x00, 0xff, 0xfe],
        });
        let sent = |raw: &str| Sent {
            sent_at_ms: 0,
            target: "https://a.test".into(),
            raw: raw.into(),
            tags: false,
            hops: Vec::new(),
            stop: RedirectStop::Final,
            error: None,
        };
        let hop = Hop {
            method: "POST".into(),
            url: "https://a.test/up".into(),
            traffic_id: 7,
            status: 200,
            headers: HeaderList::new(),
            body_text: String::new(),
            body: Arc::default(),
            body_len: 0,
            duration_ms: 1,
            version: None,
            reused: None,
            restored: Restored::Live,
        };
        let exact = Some(vec![0x00, 0xff, 0xfe]);
        assert_eq!(request_message(&tab).unwrap().request_body, exact);
        assert_eq!(response_message(&tab, &sent(raw), &hop).request_body, exact);

        // An edited body is what the text says.
        let edited = raw.replace("[Binary body, 3 bytes]", "typed");
        tab.text = edited.clone();
        assert_eq!(request_message(&tab).unwrap().request_body, None);
        assert_eq!(
            response_message(&tab, &sent(&edited), &hop).request_body,
            None
        );
    }

    fn window() -> (tempfile::TempDir, Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut app = App::new(&dir, true);
        app.repeater.load = Load::Loaded;
        let mut headers = HeaderList::new();
        headers.push("Content-Type", "text/plain");
        let hop = Hop {
            method: "GET".into(),
            url: "https://a.test/x".into(),
            traffic_id: 1,
            status: 200,
            headers,
            body_text: "ok".into(),
            body: Arc::new(b"ok".to_vec()),
            body_len: 2,
            duration_ms: 12,
            version: Some(HttpVersion::Http11),
            reused: Some(false),
            restored: Restored::Live,
        };
        let tab = &mut app.repeater.tabs[0];
        tab.sends.push(Sent {
            sent_at_ms: 0,
            target: tab.target.clone(),
            raw: tab.text.clone(),
            tags: false,
            hops: vec![Arc::new(hop)],
            stop: RedirectStop::Final,
            error: None,
        });
        tab.cursor = Some(0);
        let mut rt = Runtime::new(app, crate::view, (2400.0, 900.0), 1.0, false);
        crate::setup(&mut rt, true);
        rt.update(|app, act| app.open_in_new_tab(act, Pane::Repeater));
        rt.run_proxied();
        (temp, rt)
    }

    #[test]
    fn find_reads_the_extra_view_the_response_shows() {
        let (_temp, mut rt) = window();
        rt.update(|app, _| {
            let store = &app.host.as_ref().unwrap().store;
            let hook = domain::LuauHookRecord {
                id: "v".into(),
                name: "Mine".into(),
                phase: "view".into(),
                enabled: false,
                version: 1,
                script: "function on_view(msg) if msg.side == 'response' then \
                         return 'seen by the script' end end"
                    .into(),
                updated_at_ms: 1,
            };
            plugins::save_hook(store, &hook).unwrap();
            plugins::switch_hook(store, "v", true).unwrap();
            crate::panes::editor::extra::hooks_changed(app);
        });
        for _ in 0..6 {
            rt.run_proxied();
            rt.advance(0.1);
            rt.frame();
        }
        assert!(rt.press_key("repeater-response-mode:4"), "Mine");
        rt.frame();
        rt.update(|app, _| {
            let found = find_response(app).map(|text| text());
            assert_eq!(found.as_deref(), Some("seen by the script"));
        });
    }

    #[test]
    fn the_response_facts_are_the_pairs_status_line_not_chips() {
        let (_temp, mut rt) = window();
        for key in [
            "repeater-request-strip",
            "repeater-response-strip",
            "repeater-response-status",
            "repeater-response-mode",
            "repeater-response-wrap",
            "repeater-response-copy",
            "repeater-request-edit:area",
        ] {
            assert!(rt.rect_of(key).is_some(), "{key}");
        }
        for chip in [
            "repeater-status-code",
            "repeater-duration",
            "repeater-version",
            "repeater-connection",
        ] {
            assert!(rt.rect_of(chip).is_none(), "{chip} is a chip");
        }
        // Headers: the shared table History shows, one row per header under its head.
        assert!(rt.press_key("repeater-response-mode:1"));
        rt.advance(0.1);
        rt.advance(0.1);
        assert!(rt.rect_of("repeater-response-t0-n").is_some());
    }

    #[test]
    fn the_tab_strip_has_a_full_width_rule_the_active_tab_sits_on() {
        let (_temp, mut rt) = window();
        let pane = rt.rect_of("repeater-pane").expect("the pane");
        let strip = rt.rect_of("repeater-tab-strip").expect("the strip");
        let rule = rt.rect_of("repeater-tab-strip-rule").expect("the rule");
        assert!((rule.x - pane.x).abs() < 0.5 && (rule.w - pane.w).abs() < 0.5);
        assert!(
            (rule.y + rule.h - (strip.y + strip.h)).abs() < 0.5,
            "the strip ends on its rule"
        );
        let id = rt.state().repeater.tab().unwrap().id.clone();
        let underline = rt
            .rect_of(&format!("repeater-tab-{id}:underline"))
            .expect("the active tab's underline");
        assert!(
            (underline.y + underline.h - rule.y).abs() < 0.5,
            "{underline:?} sits on {rule:?}"
        );
        // The row below keeps its own room: it starts under the rule.
        let below = rt
            .rect_of("repeater-request-edit:area")
            .expect("the request");
        assert!(below.y > rule.y + rule.h, "{below:?} under {rule:?}");
    }

    #[test]
    fn a_selection_is_edited_decoded_from_the_request_edit_menu() {
        let (_temp, mut rt) = window();
        rt.update(|app, _| {
            app.repeater.pair.request = Mode::Raw;
            set_text(app, "GET /?q=%3Cb%3E&z=%2f HTTP/1.1\nHost: a.test\n\n");
        });
        rt.advance(0.1);
        rt.update(|_, act| {
            act.focus("repeater-request-edit:area");
            act.set_selection("repeater-request-edit:area", 8, 17);
        });
        rt.advance(0.1);
        assert!(rt.press_key("repeater-req-edit-menu"));
        rt.advance(0.1);
        assert!(rt.press_key("repeater-req-edit-menu:menu:0"));
        rt.advance(0.1);
        rt.update(|_, act| {
            act.focus("editor-decoded-value:area");
            act.set_selection("editor-decoded-value:area", 1, 2);
        });
        rt.advance(0.1);
        rt.ime_insert("i>", None);
        rt.advance(0.1);
        assert!(rt.press_key("editor-decoded-primary"));
        rt.advance(0.1);
        let text = rt.state().repeater.tab().unwrap().text.clone();
        assert_eq!(text, "GET /?q=%3Ci%3E%3E&z=%2f HTTP/1.1\nHost: a.test\n\n");
    }

    /// Selects `what` in the request's field, which shows every line end as one `\n`.
    fn select(rt: &mut Runtime<App>, field: &str, text: &str, what: &str) {
        let shown = text.replace("\r\n", "\n").replace('\r', "\n");
        let at = shown.find(what).unwrap();
        rt.update(|_, act| {
            act.focus(field);
            act.set_selection(field, at, at + what.len());
        });
        rt.advance(0.1);
    }

    #[test]
    fn a_selection_in_a_crlf_request_is_rewritten_where_it_is() {
        const FIELD: &str = "repeater-request-edit:area";
        let text = "GET /é HTTP/1.1\r\nHost: a.test\r\nX-A: é\nX-B: %3Cb%3E\r\n\r\né=%3Ci%3E\rz";
        let (_temp, mut rt) = window();
        rt.update(|app, _| {
            app.repeater.pair.request = Mode::Raw;
            // Its length is left alone, so that the selection is all that can change.
            let at = app.repeater.active;
            app.repeater.tabs[at].auto_length = false;
            set_text(app, text);
        });
        rt.advance(0.1);
        // Edit decoded, then Convert selection › URL › URL-decode.
        select(&mut rt, FIELD, text, "%3Cb%3E");
        assert!(rt.press_key("repeater-req-edit-menu"));
        rt.advance(0.1);
        assert!(rt.press_key("repeater-req-edit-menu:menu:0"));
        rt.advance(0.1);
        rt.update(|_, act| {
            act.focus("editor-decoded-value:area");
            act.set_selection("editor-decoded-value:area", 1, 2);
        });
        rt.ime_insert("é", None);
        rt.advance(0.1);
        assert!(rt.press_key("editor-decoded-primary"));
        rt.advance(0.1);
        let once = text.replace("%3Cb%3E", "%3C%C3%A9%3E");
        assert_eq!(rt.state().repeater.tab().unwrap().text, once);
        // What was written is left selected, so the next conversion takes it.
        assert!(rt.press_key("repeater-req-edit-menu"));
        rt.advance(0.1);
        assert!(rt.press_key("repeater-req-edit-menu:menu:1"));
        rt.advance(0.1);
        assert!(rt.press_key("repeater-req-edit-menu:menu:1:sub:0"));
        rt.advance(0.1);
        assert_eq!(
            rt.state().repeater.tab().unwrap().text,
            once.replace("%3C%C3%A9%3E", "<é>")
        );
    }

    #[test]
    fn a_right_click_on_the_request_field_is_not_the_message_menus_the_strips_is() {
        let (_temp, mut rt) = window();
        rt.update(|app, _| {
            app.repeater.pair.request = Mode::Raw;
            set_text(app, "GET / HTTP/1.1\nHost: a.test\n\n");
        });
        rt.advance(0.1);
        let field = rt.rect_of("repeater-request-edit:area").unwrap();
        rt.context_click(field.x + 20.0, field.y + 10.0);
        rt.advance(0.1);
        // The pane's menu, as on every field inside a pane: the message menu takes nothing.
        assert!(rt.rect_of("shell-pane-menu:menu:0").is_some());
        assert!(!rt.state().repeater.request_menu.is_open());
        rt.key_down(&weft::KeyEvent::new("Escape"));
        rt.advance(0.1);
        let strip = rt.rect_of("repeater-request-strip").unwrap();
        rt.context_click(strip.x + 20.0, strip.y + strip.h / 2.0);
        rt.advance(0.1);
        assert!(rt.state().repeater.request_menu.is_open());
    }

    /// Runs the request's Edit menu row `row` (and its submenu's `sub`).
    fn edit(rt: &mut Runtime<App>, row: usize, sub: Option<usize>) {
        assert!(rt.press_key("repeater-req-edit-menu"));
        rt.advance(0.1);
        assert!(rt.press_key(&format!("repeater-req-edit-menu:menu:{row}")));
        rt.advance(0.1);
        if let Some(sub) = sub {
            assert!(rt.press_key(&format!("repeater-req-edit-menu:menu:{row}:sub:{sub}")));
            rt.advance(0.1);
        }
    }

    #[test]
    fn what_was_written_stays_selected_when_content_length_moves_the_text() {
        const FIELD: &str = "repeater-request-edit:area";
        // Convert selection › URL › URL-encode all characters, and back.
        const ENCODE: (usize, Option<usize>) = (1, Some(3));
        const DECODE: (usize, Option<usize>) = (1, Some(0));
        let head = "POST / HTTP/1.1\nHost: a.test\n";
        for (was, encoded, back) in [
            // No Content-Length before: the line is put in above the selection.
            (
                format!("{head}\nx=<<&y"),
                format!("{head}Content-Length: 10\n\nx=%3c%3c&y"),
                format!("{head}Content-Length: 6\n\nx=<<&y"),
            ),
            // One more digit above it.
            (
                format!("{head}Content-Length: 6\n\nx=<<&y"),
                format!("{head}Content-Length: 10\n\nx=%3c%3c&y"),
                format!("{head}Content-Length: 6\n\nx=<<&y"),
            ),
        ] {
            let (_temp, mut rt) = window();
            rt.update(|app, _| {
                app.repeater.pair.request = Mode::Raw;
                let at = app.repeater.active;
                app.repeater.tabs[at].text = was.clone();
            });
            rt.advance(0.1);
            select(&mut rt, FIELD, &was, "<<");
            edit(&mut rt, ENCODE.0, ENCODE.1);
            assert_eq!(rt.state().repeater.tab().unwrap().text, encoded);
            edit(&mut rt, DECODE.0, DECODE.1);
            assert_eq!(rt.state().repeater.tab().unwrap().text, back);
        }

        // Edit decoded, then a conversion of what it wrote.
        let (_temp, mut rt) = window();
        let was = format!("{head}\nq=%3Cb%3E&z");
        rt.update(|app, _| {
            app.repeater.pair.request = Mode::Raw;
            let at = app.repeater.active;
            app.repeater.tabs[at].text = was.clone();
        });
        rt.advance(0.1);
        select(&mut rt, FIELD, &was, "%3Cb%3E");
        edit(&mut rt, 0, None);
        rt.update(|_, act| {
            act.focus("editor-decoded-value:area");
            act.set_selection("editor-decoded-value:area", 1, 2);
        });
        rt.ime_insert("<<", None);
        rt.advance(0.1);
        assert!(rt.press_key("editor-decoded-primary"));
        rt.advance(0.1);
        edit(&mut rt, DECODE.0, DECODE.1);
        assert_eq!(
            rt.state().repeater.tab().unwrap().text,
            format!("{head}Content-Length: 8\n\nq=<<<>&z")
        );
    }
}

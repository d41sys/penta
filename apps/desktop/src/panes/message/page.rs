//! Show as page: a response drawn as a browser draws it, in a dialog. A page is drawn by a
//! headless browser that reaches no network (`proxy::browser::page_picture`), with its style
//! sheets, pictures and scripts taken from History; a picture response is shown from its own
//! bytes, with no browser.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use domain::{BlobStore, HeaderList, WorkspaceStore};
use proxy::browser::{BrowserError, PictureView, RecordedPage, find_chromium, page_picture};
use proxy::recorded::{PageSession, newest_part};
use tokio::sync::oneshot;
use weft::kit::{Dialog, Tone};
use weft::{Act, Align, Cx, El, FileChoice, Picture, SaveOptions, col, row};

use super::{Message, NotStaged, header_value, heading, is_text_type, not_staged_words};
use crate::App;
use crate::panes::editor::render::picture_type;
use crate::shell::icons;
use ui::{self, FadeScroll, Kind, Surface, Tokens, space, text as role};

/// How long a page may take to be drawn once the browser has started.
const DRAW_LIMIT: Duration = Duration::from_secs(20);
const DIALOG_W: f32 = 920.0;
/// The height the picture is seen in; a taller one scrolls.
const VIEW_H: f32 = 440.0;
/// How wide a page drawn for a phone is shown, px.
const PHONE_W: f32 = 390.0;
/// The name of the file choice that saves the picture.
pub const SAVE_TAG: &str = "message-page-save";

/// The open dialog: which response, how it is drawn, and its picture.
#[derive(Debug)]
pub struct PageView {
    msg: Message,
    view: PictureView,
    load: Load,
    /// Dropped with the dialog, or when it is drawn another way: the drawing then stops and
    /// its browser ends.
    _alive: Option<oneshot::Sender<()>>,
    /// The picture Save picture… was pressed for.
    saving: Option<Arc<[u8]>>,
    request: u64,
}

#[derive(Debug)]
enum Load {
    Loading,
    Failed(NotDrawn),
    Ready(Drawn),
}

#[derive(Debug, Clone)]
struct Drawn {
    picture: Picture,
    bytes: Arc<[u8]>,
    size: (u32, u32),
    /// What a page's drawing left out; `None` for a picture response.
    page: Option<LeftOut>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LeftOut {
    missing: usize,
    /// How many parts were not sent to the page's own session, as far as Penta can tell.
    other_session: usize,
    /// The response itself is not whole.
    response_cut: bool,
    cut: bool,
    left: bool,
}

#[derive(Debug)]
enum NotDrawn {
    /// The response could not be read.
    Response(NotStaged),
    /// Neither a page nor a picture.
    Neither,
    NoBrowser,
    TooSlow(u64),
    Other(String),
}

/// A response to draw: its headers and its body, not compressed.
#[derive(Debug)]
struct Answer {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    session: PageSession,
    /// The body is only the start of what the server had to send.
    cut: bool,
}

impl Answer {
    fn content_type(&self) -> String {
        self.headers
            .iter()
            .rfind(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.trim().to_ascii_lowercase())
            .unwrap_or_default()
    }
}

/// Whether a browser shows an answer of `content_type` as a page or a picture. One with no type
/// may be either.
fn shows(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or_default().trim();
    kind.is_empty()
        || ["text/html", "application/xhtml+xml"]
            .iter()
            .any(|page| kind.eq_ignore_ascii_case(page))
        || kind
            .get(..6)
            .is_some_and(|start| start.eq_ignore_ascii_case("image/"))
}

/// Whether the menu offers Show as page: for a page or a picture, and for a message not read
/// yet, whose type is not known.
pub fn may_show(msg: &Message) -> bool {
    match &msg.response {
        Some(response) => {
            let (head, _) = proxy::show::split(response);
            shows(&header_value(head, "content-type").unwrap_or_default())
        }
        None => !msg.is_read(),
    }
}

/// The response of `msg`, from its stored bytes when it is a recorded exchange.
fn answer_of(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    msg: &Message,
) -> Result<Answer, NotStaged> {
    if let Some(id) = msg.record {
        let (record, body) = super::stored_response(store, blobs, id)?;
        let account = store
            .traffic_account(id)
            .map_err(|e| NotStaged::Other(e.to_string()))?;
        let asked = HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
        let headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
        return Ok(Answer {
            session: PageSession::new(account, &asked, &headers),
            cut: record.response_body_cut(),
            headers: pairs(&headers),
            body,
        });
    }
    let (head, body) = proxy::show::split(msg.response.as_deref().unwrap_or_default());
    if body.is_empty() {
        return Err(NotStaged::NoBody);
    }
    let kind = header_value(head, "content-type").unwrap_or_default();
    if !is_text_type(&kind) {
        return Err(NotStaged::TextOnly);
    }
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let mut headers = headers_of(head);
    let (asked, _) = proxy::show::split(&msg.request);
    let session = PageSession::new(String::new(), &headers_of(asked), &headers);
    // It was made text, whatever it was sent as.
    headers.remove("content-type");
    let kind = if kind.is_empty() { "text/html" } else { kind };
    headers.push("content-type", format!("{kind}; charset=utf-8"));
    Ok(Answer {
        headers: pairs(&headers),
        body: body.to_vec(),
        session,
        cut: false,
    })
}

/// The header lines under the first line of a message's head.
pub(super) fn headers_of(head: &str) -> HeaderList {
    let mut headers = HeaderList::new();
    for (name, value) in head.lines().skip(1).filter_map(|line| line.split_once(':')) {
        headers.push(name.trim(), value.trim());
    }
    headers
}

fn pairs(headers: &HeaderList) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

/// The picture in `bytes`, decoded once to know that it can be shown and how large it is.
fn drawn(bytes: Vec<u8>, page: Option<LeftOut>) -> Result<Drawn, NotDrawn> {
    let size = Picture::validate_bytes(&bytes).map_err(NotDrawn::Other)?;
    let bytes: Arc<[u8]> = bytes.into();
    Ok(Drawn {
        picture: Picture::from_bytes(Arc::clone(&bytes)),
        bytes,
        size,
        page,
    })
}

async fn draw(
    store: WorkspaceStore,
    blobs: BlobStore,
    browser: Option<PathBuf>,
    msg: Message,
    view: PictureView,
) -> Result<Drawn, NotDrawn> {
    let other = |e: tokio::task::JoinError| NotDrawn::Other(e.to_string());
    let url = msg.url.clone();
    let (read_store, read_blobs) = (store.clone(), blobs.clone());
    let answer = tokio::task::spawn_blocking(move || answer_of(&read_store, &read_blobs, &msg))
        .await
        .map_err(other)?
        .map_err(NotDrawn::Response)?;
    let kind = answer.content_type();
    if picture_type(&kind, &answer.body) {
        return tokio::task::spawn_blocking(move || drawn(answer.body, None))
            .await
            .map_err(other)?;
    }
    if !shows(&kind) {
        return Err(NotDrawn::Neither);
    }
    let browser = browser.ok_or(NotDrawn::NoBrowser)?;
    let page = RecordedPage {
        url: &url,
        status: 200,
        headers: &answer.headers,
        body: &answer.body,
    };
    let others = Arc::new(Mutex::new(HashSet::new()));
    let (session, seen) = (answer.session, Arc::clone(&others));
    let part = Arc::new(move |url: &str| {
        let Some(found) = newest_part(&store, &blobs, url, Some(&session))? else {
            return Ok(None);
        };
        if !found.same_session {
            let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
            seen.insert(url.to_string());
        }
        Ok(Some(found.part))
    });
    let picture = page_picture(&browser, page, part, view, DRAW_LIMIT)
        .await
        .map_err(|e| match e {
            BrowserError::TooSlow(seconds) => NotDrawn::TooSlow(seconds),
            e => NotDrawn::Other(e.to_string()),
        })?;
    let left_out = LeftOut {
        missing: picture.missing,
        other_session: others.lock().unwrap_or_else(PoisonError::into_inner).len(),
        response_cut: answer.cut,
        cut: picture.cut,
        left: picture.left,
    };
    tokio::task::spawn_blocking(move || drawn(picture.png, Some(left_out)))
        .await
        .map_err(other)?
}

/// Open the dialog on `msg`'s response, as a desktop window shows it and with its scripts off.
pub fn open(app: &mut App, msg: &Message) {
    let view = PictureView {
        phone: false,
        scripts: false,
    };
    start(app, msg.clone(), view);
}

fn start(app: &mut App, msg: Message, view: PictureView) {
    let Some(host) = app.host.clone() else { return };
    let (alive, closed) = oneshot::channel::<()>();
    app.message.requests += 1;
    let request = app.message.requests;
    app.message.page = Some(PageView {
        msg: msg.clone(),
        view,
        load: Load::Loading,
        _alive: Some(alive),
        saving: None,
        request,
    });
    let drawing = draw(
        host.store.clone(),
        host.blobs.clone(),
        find_chromium(),
        msg,
        view,
    );
    app.spawn(
        async move {
            tokio::select! {
                result = drawing => Some(result),
                _ = closed => None,
            }
        },
        move |app, _, result| {
            if let (Some(result), Some(page)) = (result, app.message.page.as_mut())
                && page.request == request
            {
                page.load = result.map_or_else(Load::Failed, Load::Ready);
            }
        },
    );
}

/// Draw the open response again, as `view`.
fn again(app: &mut App, view: PictureView) {
    if let Some(page) = app.message.page.take() {
        start(app, page.msg, view);
    }
}

/// What the picture of `url` is saved as: its host and the last name of its path.
fn file_name(url: &str, ext: &str) -> String {
    let words = heading(url);
    let place = words.split(['?', '#']).next().unwrap_or_default();
    let host = super::url_host(url);
    let last = place.rsplit('/').next().unwrap_or_default();
    let name = if last.is_empty() || last == host {
        host.to_string()
    } else {
        format!("{host}-{last}")
    };
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '-'
            }
        })
        .take(80)
        .collect();
    let safe = safe.trim_matches('.');
    match safe.to_ascii_lowercase().ends_with(&format!(".{ext}")) {
        true => safe.to_string(),
        false => format!("{safe}.{ext}"),
    }
}

/// The ending of the file a picture with these bytes goes in.
fn ending(bytes: &[u8]) -> &'static str {
    match bytes {
        [0xFF, 0xD8, ..] => "jpg",
        [b'G', b'I', b'F', ..] => "gif",
        [b'R', b'I', b'F', b'F', ..] => "webp",
        _ => "png",
    }
}

fn save(app: &mut App, act: &mut Act) {
    let Some(page) = app.message.page.as_mut() else {
        return;
    };
    let Load::Ready(drawn) = &page.load else {
        return;
    };
    let ext = ending(&drawn.bytes);
    page.saving = Some(Arc::clone(&drawn.bytes));
    let options = SaveOptions {
        name: Some(file_name(&page.msg.url, ext)),
        extensions: vec![ext.to_string()],
        ..SaveOptions::default()
    };
    act.save_panel(SAVE_TAG, options);
}

pub fn on_file_choice(app: &mut App, choice: &FileChoice) {
    let bytes = app
        .message
        .page
        .as_mut()
        .and_then(|page| page.saving.take());
    let (Some(bytes), Some(path)) = (bytes, choice.paths.first().cloned()) else {
        return;
    };
    let to = path.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || std::fs::write(&path, &bytes))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        },
        move |app, _, result| saved(app, &to, result),
    );
}

fn saved(app: &mut App, path: &Path, result: Result<(), String>) {
    match result {
        Ok(()) => {
            let said = app.format("message.page.saved", &[("path", &path.display())]);
            app.toast(Tone::Success, said);
        }
        Err(e) => {
            let said = app.format("message.page.not_saved", &[("error", &e)]);
            app.toast(Tone::Danger, said);
        }
    }
}

/// The line under the picture: how large it is, or what a page's drawing left out.
fn note(cx: &Cx, drawn: &Drawn) -> String {
    let Some(left_out) = drawn.page else {
        let (width, height) = drawn.size;
        return cx.format(
            "message.page.size",
            &[("width", &width), ("height", &height)],
        );
    };
    let mut said = vec![cx.text("message.page.nothing_sent").to_string()];
    if left_out.response_cut {
        said.push(cx.text("message.page.response_cut").to_string());
    }
    if left_out.other_session > 0 {
        let count = left_out.other_session;
        said.push(cx.plural(
            "message.page.other_session",
            count as f64,
            &[("count", &count)],
        ));
    }
    if left_out.missing > 0 {
        let count = left_out.missing;
        said.push(cx.plural("message.page.missing", count as f64, &[("count", &count)]));
    }
    if left_out.left {
        said.push(cx.text("message.page.left").to_string());
    }
    if left_out.cut {
        said.push(cx.text("message.page.cut").to_string());
    }
    said.join(" ")
}

fn region(cx: &Cx, page: &PageView) -> El<App> {
    let view = page.view;
    let retry = move |app: &mut App, _: &mut Act| again(app, view);
    let error = |words: &str| ui::error_state(cx, "message-page-error", words, retry);
    match &page.load {
        Load::Loading => {
            ui::loading_state(cx, "message-page-loading", cx.text("message.page.drawing"))
        }
        Load::Failed(NotDrawn::NoBrowser) => ui::empty_state(
            cx,
            "message-page-no-browser",
            cx.text("message.page.no_browser"),
            Some(cx.text("message.page.no_browser_hint")),
            Some(
                ui::button(
                    cx,
                    "message-page-no-browser-retry",
                    cx.text("ui.try_again"),
                    Kind::Quiet,
                )
                .on_press(retry)
                .build(cx),
            ),
        ),
        Load::Failed(NotDrawn::Neither) => ui::empty_state(
            cx,
            "message-page-neither",
            cx.text("message.page.neither"),
            None,
            None,
        ),
        Load::Failed(NotDrawn::TooSlow(seconds)) => {
            error(&cx.format("message.page.too_slow", &[("seconds", seconds)]))
        }
        Load::Failed(NotDrawn::Response(e)) => {
            error(&cx.format("message.page.not_drawn", &[("error", &not_staged_words(e))]))
        }
        Load::Failed(NotDrawn::Other(e)) => {
            error(&cx.format("message.page.not_drawn", &[("error", e)]))
        }
        Load::Ready(drawn) => {
            let (width, height) = (drawn.size.0.max(1) as f32, drawn.size.1.max(1) as f32);
            let widest = match drawn.page {
                Some(_) if view.phone => PHONE_W,
                _ => width,
            };
            let sheet = col()
                .w_full()
                .h_full()
                .align(Align::Center)
                .fade_scroll_y(cx, "message-page-scroll", Surface::Well)
                .child(
                    weft::image(&drawn.picture)
                        .key("message-page-picture")
                        .w_full()
                        .max_w(widest)
                        .aspect(width / height)
                        .label(
                            cx.format("message.page.label", &[("url", &heading(&page.msg.url))]),
                        ),
                );
            // A white page would have no edge on the dialog itself.
            ui::part::well(cx.theme(), "message-page-well", [sheet])
        }
    }
}

/// The dialog, when it is open.
pub fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(page) = &app.message.page else {
        return Vec::new();
    };
    let t = cx.theme();
    let tk = Tokens::of(t);
    let view = page.view;
    let ready = match &page.load {
        Load::Ready(drawn) => Some(drawn),
        _ => None,
    };
    // A picture response has one width and no script.
    let is_picture = ready.is_some_and(|drawn| drawn.page.is_none());
    let controls = (!is_picture).then(|| {
        row()
            .w_full()
            .gap(tk.gap * 2.0)
            .align(Align::Center)
            .child(
                ui::segmented(
                    "message-page-width",
                    cx.text("message.page.width"),
                    [
                        cx.text("message.page.desktop"),
                        cx.text("message.page.phone"),
                    ],
                )
                .selected(Some(usize::from(view.phone)))
                .on_select(move |app: &mut App, _, i| {
                    let phone = i == 1;
                    if phone != view.phone {
                        again(app, PictureView { phone, ..view });
                    }
                })
                .build(cx),
            )
            .child(
                ui::switch("message-page-scripts", cx.text("message.page.scripts"))
                    .on(view.scripts)
                    .on_change(move |app: &mut App, _, scripts| {
                        again(app, PictureView { scripts, ..view });
                    })
                    .build(cx),
            )
    });
    let save = ui::button(
        cx,
        "message-page-save",
        cx.text("message.page.save"),
        Kind::Quiet,
    )
    .icon(icons::download())
    .disabled(ready.is_none())
    .on_press(save)
    .build(cx);
    let body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            role::caption(t, heading(&page.msg.url))
                .color(t.colors.text_muted)
                .max_lines(2),
        )
        .children(controls)
        .child(col().w_full().h(VIEW_H).min_h(0.0).child(region(cx, page)))
        .children(ready.map(|drawn| {
            role::caption(t, note(cx, drawn))
                .key("message-page-note")
                .color(t.colors.text_muted)
                .max_lines(4)
        }))
        .child(ui::dialog_footer(cx, vec![save]))
        .pad_xy(0.0, space::XS);
    Dialog::new("message-page", cx.text("message.page.title"))
        .size(DIALOG_W)
        .close_label(cx.text("ui.close"))
        .child(body)
        .on_dismiss(|app: &mut App, _| app.message.page = None)
        .build(cx)
        .into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89\0\0\0\rIDATx\x9cc\xe0\xaa\x90\xfb\x0f\0\x02\xd0\x01\xa0\x14i\xdc\xa1\0\0\0\0IEND\xaeB`\x82";

    fn message(response: &str) -> Message {
        Message::from_raw(
            "https://shop.test/login?next=/",
            "GET /login HTTP/1.1\r\n\r\n".into(),
            Some(response.into()),
            "Test",
        )
    }

    #[test]
    fn the_menu_offers_it_for_pages_and_pictures() {
        for (kind, offered) in [
            ("Content-Type: Text/HTML; charset=utf-8\r\n", true),
            ("Content-Type: image/png\r\n", true),
            ("", true),
            ("Content-Type: application/json\r\n", false),
            ("Content-Type: text/css\r\n", false),
        ] {
            let msg = message(&format!("HTTP/1.1 200 OK\r\n{kind}\r\nx"));
            assert_eq!(may_show(&msg), offered, "{kind:?}");
        }
        let mut unread = message("");
        (unread.request, unread.response, unread.record) = (String::new(), None, Some(1));
        assert!(may_show(&unread));
        unread.record = None;
        assert!(!may_show(&unread));
    }

    #[test]
    fn a_picture_shows_without_a_browser_and_a_page_says_it_needs_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = WorkspaceStore::open_in_memory().unwrap();
        let blobs = BlobStore::open(dir.path()).unwrap();
        let record = store
            .record_traffic(&domain::TrafficRecord {
                method: "GET".into(),
                host: "shop.test".into(),
                path: "/logo.png".into(),
                status_code: 200,
                response_blob_hash: Some(blobs.put(PNG, &domain::blobs::pin()).unwrap()),
                response_headers_json: r#"[["content-type","image/png"]]"#.into(),
                ..domain::TrafficRecord::default()
            })
            .unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let view = PictureView {
            phone: false,
            scripts: false,
        };
        let draw = |msg: &Message| {
            runtime.block_on(draw(store.clone(), blobs.clone(), None, msg.clone(), view))
        };
        let mut logo = message("");
        (logo.response, logo.record) = (None, Some(record));
        let shown = draw(&logo).unwrap();
        assert_eq!((shown.size, shown.page), ((1, 1), None));
        assert_eq!(&shown.bytes[..], PNG);

        let page = message("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>hi");
        assert!(matches!(draw(&page), Err(NotDrawn::NoBrowser)));
        let json = message("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
        assert!(matches!(draw(&json), Err(NotDrawn::Neither)));
    }

    #[test]
    fn a_saved_picture_is_named_by_its_address() {
        for (url, name) in [
            ("https://shop.test/a/login?x=1/2", "shop.test-login.png"),
            ("https://shop.test:8443/", "shop.test-8443.png"),
            ("https://shop.test/../%2e%2e", "shop.test--2e-2e.png"),
            ("https://shop.test/logo.PNG", "shop.test-logo.PNG"),
        ] {
            assert_eq!(file_name(url, "png"), name);
        }
    }
}

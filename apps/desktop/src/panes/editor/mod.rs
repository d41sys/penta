//! The message editor's shared parts (Open Suite's `MessageEditor`): the Inspector, Convert
//! selection, the request edits (Change request method, Change body encoding, Paste URL as
//! request) and the Render view. Each is a pure function over the raw text ([`convert`],
//! [`raw`], [`render`]) and a view part that hands the rewritten text back to its caller; no
//! part holds state of its own.
//!
//! How a pane takes them in (Organizer's request and response views do):
//! - **Inspector.** [`inspector`]`(cx, key, msg, selected, edits)` beside or instead of the raw
//!   view. `selected` is the text selected in the raw view ([`selected_text`] reads it from the
//!   text area's key). [`Edits`] names who takes an edited request: without one, the request's
//!   tables are read-only. The response's headers are shown read-only: no pane edits a
//!   response in this wave (Organizer's is stashed evidence).
//! - **Convert selection and the request edits.** [`edit_menu`]`(text, area, apply, paste)`
//!   gives the items of an Edit dropdown (one level of submenus, as the kit's menus allow);
//!   [`edit_dropdown`] builds the dropdown itself with the shell's overflow key. `area` is the
//!   raw view's text area key: a conversion replaces its selection and selects the result.
//! - **Paste URL as request.** Weft cannot read the clipboard, so the item opens the caller's
//!   URL field (`paste`); [`raw::request_for_url`] makes the request from what is typed there.
//! - **Render.** [`Rendered::of`]`(content_type, body, picture_bytes)` once per response (the
//!   caller keeps it: the outline and the picture are not worked out again at every view
//!   build), then [`render_view`]`(cx, key, &rendered)`. A response held as text has lost a
//!   picture's bytes; the caller passes the real ones when it can read them.

pub mod convert;
pub mod raw;
pub mod render;

use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use weft::kit::{Dropdown, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, ImageFit, Picture, col, row};

use crate::App;
use crate::panes::message::Message;
use crate::ui::{self, FadeScroll, Tokens, form, grid, space, text as role};

use convert::{Conversion, GROUPS};
use raw::{Attribute, BodyKind, Field, Raw};

/// Who takes an edited message half: the new raw text.
/// Takes an edited message text. `Send` so it can wait for work done off the UI thread.
pub type OnText = Arc<dyn Fn(&mut App, &mut Act, String) + Send + Sync>;

/// Where the Inspector's request edits go; with no taker its tables are read-only.
#[derive(Clone, Default)]
pub struct Edits {
    request: Option<OnText>,
}

impl Edits {
    pub fn on_request(
        mut self,
        f: impl Fn(&mut App, &mut Act, String) + Send + Sync + 'static,
    ) -> Self {
        self.request = Some(Arc::new(f));
        self
    }
}

/// The selected bytes of the text area keyed `area` (its `<area>:area` field) within `text`,
/// on character boundaries; `None` when nothing is selected.
pub fn selection(cx: &Cx, area: &str, text: &str) -> Option<Range<usize>> {
    let s = cx.selection(&format!("{area}:area"))?;
    let (from, to) = (s.anchor.min(s.head), s.anchor.max(s.head));
    (from < to && to <= text.len() && text.is_char_boundary(from) && text.is_char_boundary(to))
        .then_some(from..to)
}

/// Where the caret of the text area keyed `area` is in `text` (the end when unknown).
pub fn caret(cx: &Cx, area: &str, text: &str) -> usize {
    cx.selection(&format!("{area}:area"))
        .map(|s| s.head)
        .filter(|&at| at <= text.len() && text.is_char_boundary(at))
        .unwrap_or(text.len())
}

/// The text selected in the text area keyed `area`.
pub fn selected_text<'a>(cx: &Cx, area: &str, text: &'a str) -> Option<&'a str> {
    selection(cx, area, text).map(|r| &text[r])
}

/// Characters of the selected text the Inspector decodes.
const MAX_SELECTED: usize = 4_096;

/// The Inspector: the request's attributes, query and body parameters, cookies and headers,
/// the response's headers, and the selected text's decodings. Edits rewrite the raw message
/// (Content-Length follows the body) and go to `edits`. Rows are edited in place; adding or
/// removing one is done in the raw view.
pub fn inspector(
    cx: &Cx,
    key: &str,
    msg: &Message,
    selected: Option<&str>,
    edits: Edits,
) -> El<App> {
    let request = Rc::new(Raw::parse(&msg.request));
    let mut parts = Vec::new();
    if let Some(text) = selected.filter(|s| !s.is_empty()) {
        parts.push(selected_section(cx, key, text));
    }
    if !msg.request.is_empty() {
        parts.extend(request_sections(cx, key, &request, edits.request.as_ref()));
    }
    if let Some(resp) = msg.response.as_deref().filter(|r| !r.is_empty()) {
        let response = Rc::new(Raw::parse(resp));
        let rows = header_rows(cx, &format!("{key}-resp-headers"), &response, None);
        parts.push(form::section(
            cx,
            &format!("{key}-resp-headers"),
            &format!("Response headers ({})", response.headers().len()),
            None,
            rows,
        ));
    }
    if parts.is_empty() {
        return ui::empty_state(
            cx,
            &format!("{key}-empty"),
            "Nothing to inspect",
            Some("The request and response appear here once the message has them."),
            None,
        );
    }
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0)
        .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
        .child(
            col()
                .w_full()
                .pad(Tokens::of(cx.theme()).inset)
                .child(form::sections(&format!("{key}-sections"), parts)),
        )
}

fn selected_section(cx: &Cx, key: &str, text: &str) -> El<App> {
    let t = cx.theme();
    let cut = match text.char_indices().nth(MAX_SELECTED) {
        Some((at, _)) => &text[..at],
        None => text,
    };
    let mut rows = vec![value_row(cx, "Text", cut)];
    rows.extend(
        convert::decodings(cut)
            .into_iter()
            .map(|(label, decoded)| value_row(cx, label, &decoded)),
    );
    let note = format!("{} characters selected", text.chars().count());
    form::section(
        cx,
        &format!("{key}-selected"),
        "Selected text",
        Some(&note),
        rows,
    )
    .child(
        role::caption(t, "Decodings that change nothing are left out.").color(t.colors.text_muted),
    )
}

/// A read-only name and value.
fn value_row(cx: &Cx, name: &str, value: &str) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    row()
        .w_full()
        .gap(space::SM)
        .align(Align::Start)
        .child(
            grid::words(&ink, name, t.colors.text_muted)
                .w(NAME_W)
                .shrink(0.0),
        )
        .child(
            grid::mono(&ink, role::sanitize_display(value), t.colors.text_body)
                .grow(1.0)
                .w(0.0)
                .max_lines(6),
        )
}

/// The name column's width: room for "Content-Type" and most header names, leaving the
/// value most of a narrow Inspector.
const NAME_W: f32 = 104.0;

type Rewrite = Rc<dyn Fn(&Raw, &str) -> Raw>;

/// One editable row: a name field and a value field, each rewriting `raw` through its own
/// function (`set`: the name's, the value's; `None` keeps that field read-only) and handing
/// the result to `on`. A half with no taker shows the row read-only.
fn edit_row(
    cx: &Cx,
    key: &str,
    raw: &Rc<Raw>,
    on: Option<&OnText>,
    (name, value): (&str, &str),
    (set_name, set_value): (Option<Rewrite>, Option<Rewrite>),
) -> El<App> {
    let Some(on) = on else {
        return value_row(cx, name, value);
    };
    let field = |k: String, label: &str, text: &str, set: Option<Rewrite>| -> El<App> {
        let input = ui::field(cx, &k, label, text);
        match set {
            Some(set) => {
                let (raw, on) = (Rc::clone(raw), Arc::clone(on));
                input
                    .on_change(move |s: &mut App, act, typed| {
                        on(s, act, set(&raw, &typed).to_text())
                    })
                    .build(cx)
            }
            None => input.read_only(true).build(cx),
        }
    };
    // A name that cannot change (the request line's parts) is a label, not a locked field.
    let name = match set_name {
        Some(_) => field(format!("{key}-name"), "Name", name, set_name),
        None => grid::words(
            &grid::Ink::of(cx.theme()),
            name,
            cx.theme().colors.text_muted,
        ),
    };
    row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(name.w(NAME_W).shrink(0.0))
        .child(
            field(format!("{key}-value"), "Value", value, set_value)
                .grow(1.0)
                .w(0.0),
        )
}

fn request_sections(cx: &Cx, key: &str, req: &Rc<Raw>, on: Option<&OnText>) -> Vec<El<App>> {
    let (method, target, version) = req.request_line();
    let attr = |i: usize, label: &str, value: &str, which: Attribute| {
        edit_row(
            cx,
            &format!("{key}-attr-{i}"),
            req,
            on,
            (label, value),
            (
                None,
                Some(Rc::new(move |r: &Raw, t: &str| raw::set_attribute(r, which, t)) as Rewrite),
            ),
        )
    };
    let attrs = vec![
        attr(0, "Method", method, Attribute::Method),
        attr(1, "Path", target, Attribute::Path),
        attr(2, "Protocol", version, Attribute::Protocol),
    ];
    let mut out = vec![form::section(
        cx,
        &format!("{key}-attrs"),
        "Request attributes",
        None,
        attrs,
    )];

    let params = |section: &str,
                  title: &str,
                  list: Vec<(String, String, bool)>,
                  set: fn(&Raw, usize, Field, &str) -> Raw| {
        let rows: Vec<El<App>> = list
            .iter()
            .enumerate()
            .map(|(i, (n, v, editable))| {
                let name_set: Rewrite = Rc::new(move |r: &Raw, t: &str| set(r, i, Field::Name, t));
                let value_set: Option<Rewrite> = editable.then(|| {
                    Rc::new(move |r: &Raw, t: &str| set(r, i, Field::Value, t)) as Rewrite
                });
                edit_row(
                    cx,
                    &format!("{key}-{section}-{i}"),
                    req,
                    on,
                    (n, v),
                    (Some(name_set), value_set),
                )
            })
            .collect();
        (!rows.is_empty()).then(|| {
            form::section(
                cx,
                &format!("{key}-{section}"),
                &format!("{title} ({})", rows.len()),
                None,
                rows,
            )
        })
    };
    let with_edit = |l: Vec<(String, String)>| l.into_iter().map(|(n, v)| (n, v, true)).collect();
    out.extend(params(
        "query",
        "Query parameters",
        with_edit(raw::query_params(req)),
        raw::set_query_param,
    ));
    let body = raw::body_params(req);
    let body_title = match raw::body_kind(req) {
        Some(BodyKind::Json) => "Body parameters, JSON",
        Some(BodyKind::Multipart) => "Body parameters, multipart",
        _ => "Body parameters",
    };
    out.extend(params(
        "body",
        body_title,
        body.into_iter()
            .map(|p| (p.name, p.value, p.editable_value))
            .collect(),
        raw::set_body_param,
    ));
    out.extend(params(
        "cookies",
        "Request cookies",
        with_edit(raw::cookies(req)),
        raw::set_cookie,
    ));
    let rows = header_rows(cx, &format!("{key}-req-headers"), req, on);
    out.push(form::section(
        cx,
        &format!("{key}-req-headers"),
        &format!("Request headers ({})", req.headers().len()),
        None,
        rows,
    ));
    out
}

fn header_rows(cx: &Cx, key: &str, raw: &Rc<Raw>, on: Option<&OnText>) -> Vec<El<App>> {
    raw.headers()
        .into_iter()
        .enumerate()
        .map(|(i, (n, v))| {
            edit_row(
                cx,
                &format!("{key}-{i}"),
                raw,
                on,
                (n, v),
                (
                    Some(
                        Rc::new(move |r: &Raw, t: &str| raw::set_header(r, i, Field::Name, t))
                            as Rewrite,
                    ),
                    Some(
                        Rc::new(move |r: &Raw, t: &str| raw::set_header(r, i, Field::Value, t))
                            as Rewrite,
                    ),
                ),
            )
        })
        .collect()
}

/// Convert selection: a submenu per group (URL, HTML, Base64, Construct string). Each item
/// replaces the selection of `text` with its conversion through `apply`, then selects the
/// result in the text area keyed `area`. Disabled while nothing is selected.
pub fn convert_menu(
    text: &str,
    area: &str,
    sel: Option<Range<usize>>,
    apply: &OnText,
) -> Vec<MenuOption<App>> {
    GROUPS
        .iter()
        .map(|(group, items)| {
            let subs = items
                .iter()
                .map(|&c| convert_item(text, area, sel.clone(), apply, c))
                .collect();
            MenuOption::new(*group).submenu(subs)
        })
        .collect()
}

fn convert_item(
    text: &str,
    area: &str,
    sel: Option<Range<usize>>,
    apply: &OnText,
    c: Conversion,
) -> MenuOption<App> {
    let Some(range) = sel else {
        return MenuOption::new(c.label()).disabled(true);
    };
    let (text, area, apply) = (text.to_string(), format!("{area}:area"), Arc::clone(apply));
    MenuOption::new(c.label()).on_press(move |s: &mut App, act| {
        match c.apply(&text[range.clone()]) {
            Ok(out) => {
                let mut next = String::with_capacity(text.len() + out.len());
                next.push_str(&text[..range.start]);
                next.push_str(&out);
                next.push_str(&text[range.end..]);
                apply(s, act, next);
                act.set_selection(area.clone(), range.start, range.start + out.len());
            }
            Err(e) => s.toast(Tone::Warning, format!("{}: {e}", c.label())),
        }
    })
}

/// The request edits: Change request method, Change body encoding › the three encodings (the
/// current one checked), Paste URL as request… (opens the caller's URL field).
pub fn request_menu(
    text: &str,
    apply: &OnText,
    paste: impl Fn(&mut App, &mut Act) + 'static,
) -> Vec<MenuOption<App>> {
    let req = Raw::parse(text);
    let is_request = req.request_line().2.starts_with("HTTP/");
    let current = raw::body_kind(&req);
    let method = {
        let (apply, req) = (Arc::clone(apply), req.clone());
        MenuOption::new("Change request method")
            .disabled(!is_request)
            .on_press(move |s: &mut App, act| apply(s, act, raw::change_method(&req).to_text()))
    };
    let encodings = BodyKind::ALL
        .into_iter()
        .map(|kind| {
            let (apply, req) = (Arc::clone(apply), req.clone());
            MenuOption::new(kind.label())
                .checked(current == Some(kind))
                .disabled(!is_request || current == Some(kind))
                .on_press(
                    move |s: &mut App, act| match raw::change_body_encoding(&req, kind) {
                        Some(out) => apply(s, act, out.to_text()),
                        None => s.toast(Tone::Warning, "The body has no parameters to re-encode."),
                    },
                )
        })
        .collect();
    vec![
        method,
        MenuOption::new("Change body encoding").submenu(encodings),
        MenuOption::new("Paste URL as request…").on_press(move |s: &mut App, act| paste(s, act)),
    ]
}

/// Every edit of a request's raw view: Convert selection's groups, Insert Collaborator
/// payload, then the request edits.
pub fn edit_menu(
    cx: &Cx,
    text: &str,
    area: &str,
    apply: &OnText,
    paste: impl Fn(&mut App, &mut Act) + 'static,
) -> Vec<MenuOption<App>> {
    let sel = selection(cx, area, text);
    let at = sel.clone().unwrap_or_else(|| {
        let c = caret(cx, area, text);
        c..c
    });
    let mut items = convert_menu(text, area, sel, apply);
    items.push(MenuOption::separator());
    items.push(insert_payload(text, area, at, apply));
    items.extend(request_menu(text, apply, paste));
    items
}

/// Insert Collaborator payload: a fresh payload URL (`collaborator::payload`) in place of the
/// selection or at the caret, then selected.
fn insert_payload(text: &str, area: &str, at: Range<usize>, apply: &OnText) -> MenuOption<App> {
    let (text, area, apply) = (text.to_string(), format!("{area}:area"), Arc::clone(apply));
    MenuOption::new("Insert Collaborator payload").on_press(move |s: &mut App, _| {
        let (text, area, apply, at) = (text.clone(), area.clone(), Arc::clone(&apply), at.clone());
        crate::panes::collaborator::payload(s, move |s, act, url| {
            let mut next = String::with_capacity(text.len() + url.len());
            next.push_str(&text[..at.start]);
            next.push_str(&url);
            next.push_str(&text[at.end..]);
            apply(s, act, next);
            act.set_selection(area, at.start, at.start + url.len());
        });
    })
}

/// An Edit button opening `items`, open while the shell's overflow names `key`.
pub fn edit_dropdown(app: &App, cx: &Cx, key: &str, items: Vec<MenuOption<App>>) -> El<App> {
    let open = app.shell.overflow.as_deref() == Some(key);
    let trigger = ui::button(cx, key, "Edit", ui::Kind::Quiet)
        .icon(Builtin::ChevronDown)
        .build(cx);
    let shut = key.to_string();
    Dropdown::custom(key, "Edit", trigger)
        .items(items)
        .open(open)
        .on_open(move |s: &mut App, o| s.shell.overflow = o.then(|| shut.clone()))
        .build(cx)
}

/// What the Render view shows for one response, worked out once (the caller keeps it with
/// the response) so a view build neither re-reads the page nor makes the picture again.
pub enum Rendered {
    Picture(Picture),
    /// A picture response whose bytes are not at hand (held as text only).
    PictureMissing,
    /// The page's outline as text, and its version for the code view.
    Outline(String, u64),
    None,
}

impl Rendered {
    /// The Render of a response with `content_type` and `body` as text; `picture`, the
    /// response's real bytes when the caller has them, makes a picture response drawable.
    pub fn of(content_type: &str, body: &[u8], picture: Option<(String, Vec<u8>)>) -> Rendered {
        if let Some((ct, bytes)) = picture
            && render::decide(&ct, &bytes[..bytes.len().min(64)]) == render::Render::Picture
        {
            return Rendered::Picture(Picture::from_bytes(bytes));
        }
        let picture_type = content_type
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("image/");
        match render::decide(content_type, body) {
            // Text cannot hold a picture's bytes: the type says picture, the bytes are gone.
            render::Render::Picture => Rendered::PictureMissing,
            render::Render::None if picture_type => Rendered::PictureMissing,
            render::Render::Outline(lines) => {
                let text = lines
                    .iter()
                    .map(render::line_text)
                    .collect::<Vec<_>>()
                    .join("\n");
                let version = ui::text_version(&text);
                Rendered::Outline(text, version)
            }
            render::Render::None => Rendered::None,
        }
    }
}

/// The Render view of a response: its picture, its HTML outline, or why there is none.
pub fn render_view(cx: &Cx, key: &str, rendered: &Rendered) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    match rendered {
        Rendered::Picture(p) => col()
                .key(key)
                .w_full()
                .grow(1.0)
                .h(0.0)
                .pad(tk.inset)
                .child(
                    weft::image(p)
                        .fit(ImageFit::Contain)
                        .w_full()
                        .grow(1.0)
                        .h(0.0),
                ),
        Rendered::PictureMissing => ui::empty_state(
            cx,
            key,
            "The picture is not stored here",
            Some("Only the text of this response was kept. Open the exchange in History, or Open response in browser, to see the picture."),
            None,
        ),
        Rendered::Outline(text, _) if text.is_empty() => ui::empty_state(
            cx,
            key,
            "The page has no visible content",
            Some("Raw shows its markup."),
            None,
        ),
        Rendered::Outline(text, version) => {
            col()
                .key(key)
                .w_full()
                .grow(1.0)
                .h(0.0)
                .min_h(0.0)
                .child(
                    role::caption(
                        t,
                        "An outline of the page: nothing in it is loaded or run. Open response in browser shows it drawn.",
                    )
                    .color(t.colors.text_muted)
                    .pad_xy(tk.inset, space::XS),
                )
                .child(ui::code_view(format!("{key}-outline"), text.clone(), *version).build(cx))
        }
        Rendered::None => ui::empty_state(
            cx,
            key,
            "No render for this response",
            Some("Pictures and HTML pages render here; Raw shows everything else."),
            None,
        ),
    }
}

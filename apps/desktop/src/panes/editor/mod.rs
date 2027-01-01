//! The message editor's shared parts (Open Suite's `MessageEditor`): the Inspector, Convert
//! selection, the request edits (Change request method, Change body encoding, Paste URL as
//! request) and the Render view. Each is a pure function over the raw text ([`convert`],
//! [`raw`], [`render`]) and a view part that hands the rewritten text back to its caller; what
//! a part keeps between view builds (the Inspector's [`InspectorState`]) the caller keeps.
//!
//! [`pair`] is the request/response viewer every pane shows a message in (read-only or
//! editable, one API); [`view`] draws a read message's four views and [`headers`] is the one
//! headers table, read-only in a viewer and editable in the Inspector.
//!
//! How a pane takes them in (Organizer's request and response views do):
//! - **Inspector.** [`inspector`]`(cx, key, msg, selected, edits)` beside or instead of the raw
//!   view. `selected` is the text selected in the raw view ([`field::selected_text`] reads it from the
//!   text area's key). `edits` is `None` for a read-only Inspector; [`Edits::new`] over the
//!   caller's [`InspectorState`] names who takes an edited request ([`Edits::on_request`]) and,
//!   where the response is editable (Intercept's held response), an edited response
//!   ([`Edits::on_response`]). A half with no taker shows its tables read-only. Each edit is
//!   one rewrite of the raw text through [`raw`], handed to the same taker as a raw view edit.
//! - **Convert selection and the request edits.** [`edit_menu`]`(text, field, apply, paste)`
//!   gives the items of an Edit dropdown (one level of submenus, as the kit's menus allow);
//!   [`edit_dropdown`] builds the dropdown itself with the shell's overflow key. `field` is the
//!   raw view's field key: a conversion replaces its selection and selects the result. Edit
//!   selection decoded opens [`decoded`]'s dialog.
//! - **JWT.** The Inspector and the read-only Headers view show the tokens [`token`] finds in a
//!   request ([`jwt::section`]).
//! - **Paste URL as request.** Weft cannot read the clipboard, so the item opens the caller's
//!   URL field (`paste`); [`raw::request_for_url`] makes the request from what is typed there.
//! - **Render.** [`Rendered::of`]`(content_type, body, picture_bytes)` once per response (the
//!   caller keeps it: the outline and the picture are not worked out again at every view
//!   build), then [`render_view`]`(cx, key, &rendered)`. A response held as text has lost a
//!   picture's bytes; the caller passes the real ones when it can read them.

pub mod convert;
pub mod decoded;
pub mod extra;
pub mod field;
pub mod headers;
pub mod jwt;
pub mod pair;
pub mod raw;
pub mod render;
pub mod tags;
pub mod token;
pub mod view;

use std::cell::RefCell;
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, ImageFit, Picture, col};

use crate::App;
use crate::panes::message::Message;
use ui::{self, FadeScroll, Tokens, form, space, text as role};

use convert::{Conversion, GROUPS};
use raw::{Attribute, BodyKind, Edit, Field, Raw, Refused};

/// Takes an edited message text. `Send` so it can wait for work done off the UI thread.
pub type OnText = Arc<dyn Fn(&mut App, &mut Act, String) + Send + Sync>;

/// A table of the Inspector whose rows can be added and removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Query,
    Body,
    Cookies,
    RequestHeaders,
    ResponseHeaders,
}

impl Section {
    const COUNT: usize = 5;

    fn slug(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Body => "body",
            Self::Cookies => "cookies",
            Self::RequestHeaders => "req-headers",
            Self::ResponseHeaders => "resp-headers",
        }
    }

    /// The rows: name, value, and whether the value can be edited (a file part's cannot).
    fn rows(self, raw: &Raw) -> Vec<(String, String, bool)> {
        let editable =
            |l: Vec<(String, String)>| l.into_iter().map(|(n, v)| (n, v, true)).collect();
        match self {
            Self::Query => editable(raw::query_params(raw)),
            Self::Body => raw::body_params(raw)
                .into_iter()
                .map(|p| (p.name, p.value, p.editable_value))
                .collect(),
            Self::Cookies => editable(raw::cookies(raw)),
            Self::RequestHeaders | Self::ResponseHeaders => raw
                .headers()
                .into_iter()
                .map(|(n, v)| (n.to_string(), v.to_string(), true))
                .collect(),
        }
    }

    /// Row `index`'s name or value set to `text`.
    pub fn set(self, raw: &Raw, index: usize, field: Field, text: &str) -> Edit {
        match self {
            Self::Query => raw::set_query_param(raw, index, field, text),
            Self::Body => raw::set_body_param(raw, index, field, text),
            Self::Cookies => raw::set_cookie(raw, index, field, text),
            Self::RequestHeaders | Self::ResponseHeaders => {
                raw::set_header(raw, index, field, text)
            }
        }
    }

    /// A row `name` = `value` added last; a new row needs a name.
    pub fn add(self, raw: &Raw, name: &str, value: &str) -> Edit {
        if name.is_empty() {
            return Err(raw::NO_NAME);
        }
        match self {
            Self::Query => raw::add_query_param(raw, name, value),
            Self::Body => raw::add_body_param(raw, name, value),
            Self::Cookies => raw::add_cookie(raw, name, value),
            Self::RequestHeaders | Self::ResponseHeaders => raw::add_header(raw, name, value),
        }
    }

    /// Row `index` removed.
    pub fn remove(self, raw: &Raw, index: usize) -> Raw {
        match self {
            Self::Query => raw::remove_query_param(raw, index),
            Self::Body => raw::remove_body_param(raw, index),
            Self::Cookies => raw::remove_cookie(raw, index),
            Self::RequestHeaders | Self::ResponseHeaders => raw::remove_header(raw, index),
        }
    }
}

/// What the Inspector keeps between view builds; the pane hosting it keeps one per Inspector.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectorState {
    /// The name and value typed into each section's new row, by [`Section`] order.
    adding: [(String, String); Section::COUNT],
    /// The section whose last edit was refused, and why. Cleared by the next edit made.
    refused: Option<(Section, Refused)>,
    /// The JWT section: which token, what is typed for it and the key it is signed with.
    pub(crate) jwt: jwt::State,
}

type StateOf = Arc<dyn Fn(&mut App) -> &mut InspectorState + Send + Sync>;

/// Where the Inspector's edits go: the state it keeps (the caller's) and a taker per half;
/// a half with no taker is read-only.
#[derive(Clone)]
pub struct Edits<'a> {
    state: &'a InspectorState,
    of: StateOf,
    request: Option<OnText>,
    response: Option<OnText>,
}

impl<'a> Edits<'a> {
    /// Edits over `state`, which `of` reaches in the app.
    pub fn new(
        state: &'a InspectorState,
        of: impl Fn(&mut App) -> &mut InspectorState + Send + Sync + 'static,
    ) -> Self {
        Self {
            state,
            of: Arc::new(of),
            request: None,
            response: None,
        }
    }

    pub fn on_request(
        mut self,
        f: impl Fn(&mut App, &mut Act, String) + Send + Sync + 'static,
    ) -> Self {
        self.request = Some(Arc::new(f));
        self
    }

    /// Only where the response itself is being edited (Intercept's held response); a
    /// response shown as a record stays read-only.
    pub fn on_response(
        mut self,
        f: impl Fn(&mut App, &mut Act, String) + Send + Sync + 'static,
    ) -> Self {
        self.response = Some(Arc::new(f));
        self
    }

    fn taker(&self, on: Option<&OnText>) -> Option<Taker<'a>> {
        on.map(|on| Taker {
            state: self.state,
            of: Arc::clone(&self.of),
            on: Arc::clone(on),
        })
    }
}

/// One half's taker: its edits go to `on`, its refusals and new rows to the state.
#[derive(Clone)]
struct Taker<'a> {
    state: &'a InspectorState,
    of: StateOf,
    on: OnText,
}

impl Taker<'_> {
    /// A handler that hands `edit`'s text on, or keeps why `section` refused it.
    fn handler(
        &self,
        section: Option<Section>,
        edit: impl Fn(&mut App) -> Edit + 'static,
    ) -> impl Fn(&mut App, &mut Act) + 'static {
        let (of, on) = (Arc::clone(&self.of), Arc::clone(&self.on));
        move |s: &mut App, act: &mut Act| {
            let edit = edit(s);
            take(s, act, &of, &on, section, edit);
        }
    }
}

fn take(
    s: &mut App,
    act: &mut Act,
    of: &StateOf,
    on: &OnText,
    section: Option<Section>,
    edit: Edit,
) {
    match edit {
        Ok(raw) => {
            of(s).refused = None;
            on(s, act, raw.to_text());
        }
        Err(why) => {
            if let Some(section) = section {
                of(s).refused = Some((section, why));
            }
        }
    }
}

/// The tokens found for each Inspector, with the hash of the request they were found in.
type Searched = HashMap<String, (u64, Rc<Vec<token::Found>>)>;

thread_local! {
    static SEARCHED: RefCell<Searched> = RefCell::default();
}

/// [`token::find`] for the Inspector keyed `key`: searched again only when the request changed.
fn tokens_of(key: &str, request: &str) -> Rc<Vec<token::Found>> {
    let revision = ui::text_version(request);
    SEARCHED.with_borrow_mut(|cache| match cache.get(key) {
        Some((have, found)) if *have == revision => Rc::clone(found),
        _ => {
            let found = Rc::new(token::find(request));
            cache.insert(key.to_string(), (revision, Rc::clone(&found)));
            found
        }
    })
}

/// Characters of the selected text the Inspector decodes.
const MAX_SELECTED: usize = 4_096;

/// The Inspector: the request's attributes, query and body parameters, cookies and headers,
/// the response's headers, and the selected text's decodings. Edits rewrite the raw message
/// (Content-Length follows the body) and go to `edits`' taker for that half: a row edited in
/// place, a row added last (each editable table ends in a new row), a row removed. An edit
/// that would break the message's syntax is refused, and the reason shows under its table.
pub fn inspector(
    cx: &Cx,
    key: &str,
    msg: &Message,
    selected: Option<&str>,
    edits: Option<Edits>,
) -> El<App> {
    let mut parts = Vec::new();
    if let Some(text) = selected.filter(|s| !s.is_empty()) {
        parts.push(selected_section(cx, key, text));
    }
    if !msg.request.is_empty() {
        let request = Rc::new(Raw::parse(&msg.request));
        let taker = edits.as_ref().and_then(|e| e.taker(e.request.as_ref()));
        if let Some(edits) = &edits {
            let tokens = tokens_of(key, &msg.request);
            if !tokens.is_empty() {
                let edit = taker
                    .as_ref()
                    .map(|t| (msg.request.as_str(), Arc::clone(&t.on)));
                parts.push(jwt::section(
                    cx,
                    &format!("{key}-jwt"),
                    &tokens,
                    (&edits.state.jwt, Arc::clone(&edits.of)),
                    edit,
                ));
            }
        }
        parts.extend(request_sections(cx, key, &request, taker.as_ref()));
    }
    if let Some(resp) = msg.response.as_deref().filter(|r| !r.is_empty()) {
        let response = Rc::new(Raw::parse(resp));
        let taker = edits.as_ref().and_then(|e| e.taker(e.response.as_ref()));
        parts.extend(table(
            cx,
            key,
            &response,
            Section::ResponseHeaders,
            cx.text("editor.response_headers"),
            taker.as_ref(),
        ));
    }
    if parts.is_empty() {
        return ui::empty_state(
            cx,
            &format!("{key}-empty"),
            cx.text("editor.nothing_to_inspect"),
            Some(cx.text("editor.nothing_to_inspect_hint")),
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
    let decodings = convert::decodings(cut);
    let name_w = headers::name_w(
        &headers::Look::of(t).flush(),
        [cx.text("editor.text")]
            .into_iter()
            .chain(decodings.iter().map(|(l, _)| *l)),
    );
    let sel = format!("{key}-selected");
    let mut rows = vec![value_row(
        cx,
        &format!("{sel}-0"),
        name_w,
        cx.text("editor.text"),
        cut,
    )];
    rows.extend(
        decodings
            .into_iter()
            .enumerate()
            .map(|(i, (label, decoded))| {
                value_row(cx, &format!("{sel}-{}", i + 1), name_w, label, &decoded)
            }),
    );
    let note = cx.plural("editor.chars_selected", text.chars().count() as f64, &[]);
    form::section(
        cx,
        &format!("{key}-selected"),
        cx.text("editor.selected_text"),
        Some(&note),
        [col().key(format!("{sel}-table")).w_full().children(rows)],
    )
    .child(role::caption(t, cx.text("editor.decodings_left_out")).color(t.colors.text_muted))
}

/// A read-only name and value row; the value wraps, so a long decoding shows in full.
fn value_row(cx: &Cx, key: &str, name_w: f32, name: &str, value: &str) -> El<App> {
    let look = headers::Look::of(cx.theme()).flush();
    headers::read_row(
        &look,
        key,
        name_w,
        true,
        (name, &ui::text::sanitize_display(value)),
        cx.theme().colors.text_muted,
    )
}

/// Whether `text` is what a field shows of it: no control characters (a tab apart), no
/// byte-order mark, no replacement character where bytes were not text.
fn shows_exactly(text: &str) -> bool {
    !text
        .chars()
        .any(|c| (c.is_control() && c != '\t') || c == '\u{feff}' || c == '\u{fffd}')
}

type Rewrite = Rc<dyn Fn(&Raw, &str) -> Edit>;
type Remove = Rc<dyn Fn(&Raw) -> Raw>;

/// One editable row: a name cell and a value cell, each rewriting `raw` through its own
/// function (`set`: the name's, the value's; `None` keeps that part read-only) and handing
/// the result to the taker, then a remove button when the row can go (`remove`). A half with
/// no taker shows the row read-only.
fn edit_row(
    cx: &Cx,
    key: &str,
    raw: &Rc<Raw>,
    (taker, section): (Option<&Taker>, Option<Section>),
    (name_w, name, value): (f32, &str, &str),
    (set_name, set_value): (Option<Rewrite>, Option<Rewrite>),
    remove: Option<Remove>,
) -> El<App> {
    let Some(taker) = taker else {
        return value_row(cx, key, name_w, name, value);
    };
    let t = cx.theme();
    let look = headers::Look::of(t).flush();
    // A field would show these words changed: a row whose bytes it cannot show is not edited
    // there, so every other edit passes it through as it was written.
    let exact = shows_exactly(name) && shows_exactly(value);
    let (set_name, set_value) = if exact {
        (set_name, set_value)
    } else {
        (None, None)
    };
    let cell = |k: String, label: &str, text: &str, ink, set: Rewrite| -> El<App> {
        let (raw, of, on) = (Rc::clone(raw), Arc::clone(&taker.of), Arc::clone(&taker.on));
        headers::cell(&k, label, text, ink, move |s: &mut App, act, typed| {
            take(s, act, &of, &on, section, set(&raw, typed))
        })
        .build(cx)
    };
    // A part that cannot change (the request line's, a file part's value) is the same words,
    // not a locked field.
    let name = match set_name {
        Some(set) => cell(
            format!("{key}-name"),
            cx.text("editor.name"),
            name,
            look.name,
            set,
        ),
        None => headers::fixed_name(&look, name),
    };
    let value = match set_value {
        Some(set) => cell(
            format!("{key}-value"),
            cx.text("editor.value"),
            value,
            look.value,
            set,
        ),
        None if exact => headers::fixed_value(&look, value),
        None => headers::fixed_value(&look, value).tooltip(cx.text("editor.not_shown")),
    };
    let remove = remove.map(|remove| {
        let raw = Rc::clone(raw);
        ui::icon_button(
            cx,
            &format!("{key}-remove"),
            cx.text("editor.remove_row"),
            Builtin::Trash,
        )
        .on_press(taker.handler(section, move |_| Ok(remove(&raw))))
        .build(cx)
    });
    headers::edit_row(&look, name_w, name, value, remove)
}

/// The new row ending an editable table: a name cell, a value cell and Add (Return in the
/// value cell adds too). What is typed is kept in the Inspector's state until it is added.
fn add_row(
    cx: &Cx,
    key: &str,
    raw: &Rc<Raw>,
    section: Section,
    name_w: f32,
    taker: &Taker,
) -> El<App> {
    let slot = section as usize;
    let (name, value) = &taker.state.adding[slot];
    let add = {
        let raw = Rc::clone(raw);
        let of = Arc::clone(&taker.of);
        move |s: &mut App| {
            let (name, value) = &of(s).adding[slot];
            let edit = section.add(&raw, name, value);
            if edit.is_ok() {
                of(s).adding[slot] = Default::default();
            }
            edit
        }
    };
    let add = Rc::new(taker.handler(Some(section), add));
    let t = cx.theme();
    let look = headers::Look::of(t).flush();
    let typed = |i: usize,
                 k: &str,
                 (label, hint): (&str, &str),
                 text: &str,
                 ink,
                 submit: Option<headers::Submit>| {
        let of = Arc::clone(&taker.of);
        let cell = headers::cell(k, label, text, ink, move |s: &mut App, _, typed| {
            let row = &mut of(s).adding[slot];
            *if i == 0 { &mut row.0 } else { &mut row.1 } = typed.to_string();
        })
        .placeholder(hint);
        match submit {
            Some(f) => cell.on_submit(move |s: &mut App, act| f(s, act)),
            None => cell,
        }
        .build(cx)
    };
    let submit: headers::Submit = Rc::clone(&add) as _;
    let button = ui::icon_button(
        cx,
        &format!("{key}-add"),
        cx.text("editor.add_row"),
        Builtin::Plus,
    )
    .disabled(name.is_empty())
    .on_press(move |s: &mut App, act| add(s, act))
    .build(cx);
    headers::edit_row(
        &look,
        name_w,
        typed(
            0,
            &format!("{key}-new-name"),
            (cx.text("editor.new_name"), cx.text("editor.name_hint")),
            name,
            look.name,
            None,
        ),
        typed(
            1,
            &format!("{key}-new-value"),
            (cx.text("editor.new_value"), cx.text("editor.value_hint")),
            value,
            look.value,
            Some(submit),
        ),
        Some(button),
    )
    .key(format!("{key}-new"))
}

/// An editable table of `raw` (`section`): its rows, then, with a taker, the new row and the
/// reason the last edit in it was refused. A read-only table with no rows is left out.
fn table(
    cx: &Cx,
    key: &str,
    raw: &Rc<Raw>,
    section: Section,
    title: &str,
    taker: Option<&Taker>,
) -> Option<El<App>> {
    let list = section.rows(raw);
    if list.is_empty() && taker.is_none() {
        return None;
    }
    let count = list.len();
    let key = format!("{key}-{}", section.slug());
    let look = headers::Look::of(cx.theme()).flush();
    let name_w = headers::name_w(&look, list.iter().map(|(n, _, _)| n.as_str()));
    let mut rows: Vec<El<App>> = list
        .iter()
        .enumerate()
        .map(|(i, (n, v, editable))| {
            let name_set: Rewrite =
                Rc::new(move |r: &Raw, t: &str| section.set(r, i, Field::Name, t));
            let value_set = editable.then(|| {
                Rc::new(move |r: &Raw, t: &str| section.set(r, i, Field::Value, t)) as Rewrite
            });
            edit_row(
                cx,
                &format!("{key}-{i}"),
                raw,
                (taker, Some(section)),
                (name_w, n, v),
                (Some(name_set), value_set),
                Some(Rc::new(move |r: &Raw| section.remove(r, i))),
            )
        })
        .collect();
    let refused = taker.and_then(|t| t.state.refused.filter(|(s, _)| *s == section));
    if let Some(taker) = taker {
        rows.push(add_row(cx, &key, raw, section, name_w, taker));
    }
    let table = col().key(format!("{key}-table")).w_full().children(rows);
    let table = form::section(cx, &key, &format!("{title} ({count})"), None, [table]);
    Some(match refused {
        Some((_, why)) => {
            table.child(form::error(cx.theme(), &format!("{key}-refused"), cx.text(why)).w_full())
        }
        None => table,
    })
}

fn request_sections(cx: &Cx, key: &str, req: &Rc<Raw>, taker: Option<&Taker>) -> Vec<El<App>> {
    let (method, target, version) = req.request_line();
    let name_w = headers::name_w(
        &headers::Look::of(cx.theme()).flush(),
        [
            cx.text("editor.method"),
            cx.text("editor.path"),
            cx.text("editor.protocol"),
        ],
    );
    let attr = |i: usize, label: &str, value: &str, which: Attribute| {
        edit_row(
            cx,
            &format!("{key}-attr-{i}"),
            req,
            (taker, None),
            (name_w, label, value),
            (
                None,
                Some(
                    Rc::new(move |r: &Raw, t: &str| Ok(raw::set_attribute(r, which, t))) as Rewrite,
                ),
            ),
            None,
        )
    };
    let attrs = vec![
        attr(0, cx.text("editor.method"), method, Attribute::Method),
        attr(1, cx.text("editor.path"), target, Attribute::Path),
        attr(2, cx.text("editor.protocol"), version, Attribute::Protocol),
    ];
    // Three one-line rows of one height: parted by the gap, not a rule each.
    let t = cx.theme();
    let mut out = vec![
        col()
            .key(format!("{key}-attrs"))
            .w_full()
            .gap(Tokens::of(t).gap)
            .child(role::title(t, cx.text("editor.request_attributes")))
            .child(
                col()
                    .key(format!("{key}-attrs-rows"))
                    .w_full()
                    .children(attrs),
            ),
    ];

    out.extend(table(
        cx,
        key,
        req,
        Section::Query,
        cx.text("editor.query_params"),
        taker,
    ));
    // A body takes new parameters only in a format that carries them.
    let (body_title, body_taker) = match raw::body_kind(req) {
        Some(BodyKind::Json) => (cx.text("editor.body_params_json"), taker),
        Some(BodyKind::Multipart) => (cx.text("editor.body_params_multipart"), taker),
        Some(BodyKind::Form) => (cx.text("editor.body_params"), taker),
        None => (cx.text("editor.body_params"), None),
    };
    out.extend(table(cx, key, req, Section::Body, body_title, body_taker));
    out.extend(table(
        cx,
        key,
        req,
        Section::Cookies,
        cx.text("editor.request_cookies"),
        taker,
    ));
    out.extend(table(
        cx,
        key,
        req,
        Section::RequestHeaders,
        cx.text("editor.request_headers"),
        taker,
    ));
    out
}

/// Convert selection: a submenu per group (URL, HTML, Base64, Construct string). Each item
/// replaces the selection of `text` with its conversion through `apply`, then selects the
/// result in the field keyed `field`. Disabled while nothing is selected.
pub fn convert_menu(
    text: &str,
    field: &str,
    sel: Option<Range<usize>>,
    (apply, current): (&OnText, &decoded::Current),
) -> Vec<MenuOption<App>> {
    GROUPS
        .iter()
        .map(|(group, items)| {
            let subs = items
                .iter()
                .map(|&c| convert_item(text, field, sel.clone(), (apply, current), c))
                .collect();
            let group = if *group == "Construct string" {
                crate::i18n::text("editor.construct_string")
            } else {
                (*group).to_string()
            };
            MenuOption::new(group).submenu(subs)
        })
        .collect()
}

fn convert_item(
    text: &str,
    field: &str,
    sel: Option<Range<usize>>,
    (apply, current): (&OnText, &decoded::Current),
    c: Conversion,
) -> MenuOption<App> {
    let Some(range) = sel else {
        return MenuOption::new(crate::i18n::text(c.key())).disabled(true);
    };
    let (text, area) = (text.to_string(), field.to_string());
    let (apply, current) = (Arc::clone(apply), Arc::clone(current));
    MenuOption::new(crate::i18n::text(c.key())).on_press(move |s: &mut App, act| {
        match c.apply(&text[range.clone()]) {
            Ok(out) => {
                let mut next = String::with_capacity(text.len() + out.len());
                next.push_str(&text[..range.start]);
                next.push_str(&out);
                next.push_str(&text[range.end..]);
                let written = range.start..range.start + out.len();
                write_and_select(s, act, (&apply, &current), next, written, &area);
            }
            Err(e) => s.toast(Tone::Warning, format!("{}: {e}", s.text(c.key()))),
        }
    })
}

/// Writes `next` into the pane and selects `written` of it where the pane now has it.
fn write_and_select(
    app: &mut App,
    act: &mut Act,
    (apply, current): (&OnText, &decoded::Current),
    next: String,
    written: Range<usize>,
    field: &str,
) {
    let before = next.clone();
    apply(app, act, next);
    if let Some(now) = current(app) {
        let written = field::moved(&before, now, written);
        field::InField::of(now, written).select(act, field.to_string());
    }
}

/// The request edits: Change request method, Change body encoding › the three encodings (the
/// current one checked), Paste URL as request… (opens the caller's URL field).
pub fn request_menu(text: &str, apply: &OnText, paste: Option<Paste>) -> Vec<MenuOption<App>> {
    let req = Raw::parse(text);
    let is_request = req.request_line().2.starts_with("HTTP/");
    let current = raw::body_kind(&req);
    let method = {
        let (apply, req) = (Arc::clone(apply), req.clone());
        MenuOption::new(crate::i18n::text("editor.change_method"))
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
                        None => s.toast(Tone::Warning, s.text("editor.no_params_to_reencode")),
                    },
                )
        })
        .collect();
    let mut items = vec![
        method,
        MenuOption::new(crate::i18n::text("editor.change_encoding")).submenu(encodings),
    ];
    items.extend(
        paste.map(|paste| MenuOption::new(crate::i18n::text("editor.paste_url")).on_press(paste)),
    );
    items
}

/// Edit selection decoded…: the dialog of [`decoded`] over the selection.
fn decoded_item(
    text: &str,
    field: &str,
    sel: Option<Range<usize>>,
    (apply, current): (&OnText, &decoded::Current),
) -> MenuOption<App> {
    let item = MenuOption::new(crate::i18n::text("editor.decoded.edit"));
    let Some(range) = sel else {
        return item.disabled(true);
    };
    let (text, field) = (text.to_string(), field.to_string());
    let (apply, current) = (Arc::clone(apply), Arc::clone(current));
    item.on_press(move |s: &mut App, _| {
        decoded::open(
            s,
            (&text, &field, range.clone()),
            (Arc::clone(&apply), Arc::clone(&current)),
        );
    })
}

/// Where Paste URL as request opens its field, for a pane that has one.
pub type Paste = fn(&mut App, &mut Act);

/// Every edit of a request's raw view: Edit selection decoded, Convert selection's groups,
/// Insert Collaborator payload, then the request edits. `field` is the raw view's field.
pub fn edit_menu(
    cx: &Cx,
    text: &str,
    key: &str,
    (apply, current): (&OnText, &decoded::Current),
    paste: Option<Paste>,
) -> Vec<MenuOption<App>> {
    let sel = field::selection(cx, key, text);
    let at = sel.clone().unwrap_or_else(|| {
        let c = field::caret(cx, key, text);
        c..c
    });
    let mut items = vec![decoded_item(text, key, sel.clone(), (apply, current))];
    items.extend(convert_menu(text, key, sel, (apply, current)));
    items.push(MenuOption::separator());
    items.push(insert_payload(text, key, at, (apply, current)));
    items.extend(request_menu(text, apply, paste));
    items
}

/// Insert Collaborator payload: a fresh payload URL (`collaborator::payload`) in place of the
/// selection or at the caret, then selected.
fn insert_payload(
    text: &str,
    field: &str,
    at: Range<usize>,
    (apply, current): (&OnText, &decoded::Current),
) -> MenuOption<App> {
    let (text, area) = (text.to_string(), field.to_string());
    let (apply, current) = (Arc::clone(apply), Arc::clone(current));
    MenuOption::new(crate::i18n::text("editor.insert_collaborator")).on_press(
        move |s: &mut App, _| {
            let (text, area, at) = (text.clone(), area.clone(), at.clone());
            let (apply, current) = (Arc::clone(&apply), Arc::clone(&current));
            crate::panes::collaborator::payload(s, move |s, act, url| {
                let mut next = String::with_capacity(text.len() + url.len());
                next.push_str(&text[..at.start]);
                next.push_str(&url);
                next.push_str(&text[at.end..]);
                let written = at.start..at.start + url.len();
                write_and_select(s, act, (&apply, &current), next, written, &area);
            });
        },
    )
}

/// An Edit button opening `items`, open while the shell's overflow names `key`.
pub fn edit_dropdown(app: &App, cx: &Cx, key: &str, items: Vec<MenuOption<App>>) -> El<App> {
    menu_button(app, cx, (key, cx.text("editor.edit")), items)
}

/// A strip's button named `label` opening `items`, open while the shell's overflow names `key`.
fn menu_button(
    app: &App,
    cx: &Cx,
    (key, label): (&str, &str),
    items: Vec<MenuOption<App>>,
) -> El<App> {
    let open = app.shell.overflow.as_deref() == Some(key);
    let trigger = ui::button(cx, key, label, ui::Kind::Quiet)
        .icon(Builtin::ChevronDown)
        .build(cx);
    let shut = key.to_string();
    ui::dropdown(cx, key, label, trigger, open)
        .items(items)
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
        Rendered::PictureMissing => ui::empty_words(
            cx,
            key,
            cx.text("editor.no_picture"),
            cx.text("editor.no_picture_hint"),
        ),
        Rendered::Outline(text, _) if text.is_empty() => ui::empty_words(
            cx,
            key,
            cx.text("editor.no_content"),
            cx.text("editor.no_content_hint"),
        ),
        Rendered::Outline(text, version) => col()
            .key(key)
            .w_full()
            .grow(1.0)
            .h(0.0)
            .min_h(0.0)
            .child(
                role::caption(t, cx.text("editor.outline"))
                    .color(t.colors.text_muted)
                    .pad_xy(tk.inset, space::XS),
            )
            .child(ui::code_view(format!("{key}-outline"), text.clone(), *version).build(cx)),
        Rendered::None => ui::empty_words(
            cx,
            key,
            cx.text("editor.no_render"),
            cx.text("editor.no_render_hint"),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::cell::{Cell, RefCell};

    use serde_json::Value;
    use weft::Runtime;

    use super::*;

    const REQUEST: &str = "POST /cart?x=1 HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=abc\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nq=1";
    const RESPONSE: &str = "HTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 2\n\nok";

    /// A header row whose value no field can show: a control character, then bytes that were
    /// not text.
    const RESPONSE_ODD: &str =
        "HTTP/1.1 200 OK\nContent-Type: text/plain\nX-B: a\u{1}b\u{fffd}\nContent-Length: 2\n\nok";

    thread_local! {
        /// Whether the hosted response has the odd header row.
        static ODD: Cell<bool> = const { Cell::new(false) };
        /// Whether the hosted response is being edited (Intercept's held response).
        static EDIT_RESPONSE: Cell<bool> = const { Cell::new(false) };
        /// The last text each half's taker got: (request, response).
        static TAKEN: RefCell<(Option<String>, Option<String>)> = const { RefCell::new((None, None)) };
    }

    fn view(app: &App, cx: &Cx) -> El<App> {
        let msg = Message {
            request: REQUEST.to_string(),
            response: Some(if ODD.get() { RESPONSE_ODD } else { RESPONSE }.to_string()),
            ..Message::default()
        };
        let mut edits = Edits::new(&app.organizer.pair.request_inspector, |s: &mut App| {
            &mut s.organizer.pair.request_inspector
        })
        .on_request(|_, _, t| TAKEN.with(|k| k.borrow_mut().0 = Some(t)));
        if EDIT_RESPONSE.get() {
            edits = edits.on_response(|_, _, t| TAKEN.with(|k| k.borrow_mut().1 = Some(t)));
        }
        col()
            .w_full()
            .h_full()
            .child(inspector(cx, "t", &msg, None, Some(edits)))
    }

    fn window(edit_response: bool) -> (tempfile::TempDir, Runtime<App>) {
        window_with(edit_response, false)
    }

    fn window_with(edit_response: bool, odd: bool) -> (tempfile::TempDir, Runtime<App>) {
        ODD.set(odd);
        EDIT_RESPONSE.set(edit_response);
        TAKEN.with(|k| *k.borrow_mut() = (None, None));
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let rt = Runtime::new(App::new(&dir, true), view, (520.0, 2400.0), 1.0, false);
        (temp, rt)
    }

    fn has(rt: &mut Runtime<App>, key: &str) -> bool {
        fn find(n: &Value, key: &str) -> bool {
            n["key"] == key
                || n["children"]
                    .as_array()
                    .is_some_and(|c| c.iter().any(|c| find(c, key)))
        }
        find(&rt.tree(), key)
    }

    fn taken() -> (Option<String>, Option<String>) {
        TAKEN.with(|k| k.borrow().clone())
    }

    #[test]
    fn a_response_shown_as_a_record_keeps_its_headers_read_only() {
        let (_temp, mut rt) = window(false);
        assert!(has(&mut rt, "t-req-headers-0-value"));
        assert!(has(&mut rt, "t-req-headers-add"));
        assert!(has(&mut rt, "t-resp-headers"));
        assert!(!has(&mut rt, "t-resp-headers-0-value"));
        assert!(!has(&mut rt, "t-resp-headers-0-remove"));
        assert!(!has(&mut rt, "t-resp-headers-add"));
    }

    #[test]
    fn an_edited_response_adds_and_removes_header_rows() {
        let (_temp, mut rt) = window(true);
        assert!(has(&mut rt, "t-resp-headers-0-value"));
        assert!(rt.press_key("t-resp-headers-0-remove"));
        assert_eq!(
            taken().1.as_deref(),
            Some("HTTP/1.1 200 OK\nContent-Length: 2\n\nok")
        );
        assert!(rt.focus("t-resp-headers-new-name:input"));
        assert!(rt.type_text("X-Frame-Options"));
        assert!(rt.focus("t-resp-headers-new-value:input"));
        assert!(rt.type_text("DENY"));
        assert!(rt.press_key("t-resp-headers-add"));
        assert_eq!(
            taken().1.as_deref(),
            Some(
                "HTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 2\nX-Frame-Options: DENY\n\nok"
            )
        );
        assert_eq!(taken().0, None, "the request was not touched");
        // The new row is empty again for the next one.
        assert_eq!(
            rt.state().organizer.pair.request_inspector,
            InspectorState::default()
        );
    }

    #[test]
    fn a_row_with_bytes_no_field_shows_is_not_editable_and_survives_other_edits() {
        const B: &str = "X-B: a\u{1}b\u{fffd}\n";
        let (_temp, mut rt) = window_with(true, true);
        assert!(!has(&mut rt, "t-resp-headers-1-value:input"));
        assert!(!has(&mut rt, "t-resp-headers-1-name:input"));
        assert!(has(&mut rt, "t-resp-headers-1-remove"));
        assert!(has(&mut rt, "t-resp-headers-0-value:input"));
        // Row A removed: B stays as written.
        assert!(rt.press_key("t-resp-headers-0-remove"));
        let text = taken().1.unwrap();
        assert!(
            text.contains(B) && !text.contains("Content-Type"),
            "{text:?}"
        );
        // Row A edited: B stays as written.
        assert!(rt.focus("t-resp-headers-0-value:input"));
        assert!(rt.type_text("x"));
        assert!(taken().1.unwrap().contains(B));
        // A row added: B stays as written.
        assert!(rt.focus("t-resp-headers-new-name:input"));
        assert!(rt.type_text("X-C"));
        assert!(rt.press_key("t-resp-headers-add"));
        assert!(taken().1.unwrap().contains(B));
    }

    #[test]
    fn a_refused_add_says_why_under_its_table_and_changes_nothing() {
        let (_temp, mut rt) = window(false);
        assert!(rt.focus("t-cookies-new-name:input"));
        assert!(rt.type_text("a b"));
        assert!(rt.press_key("t-cookies-add"));
        assert_eq!(taken(), (None, None));
        assert!(has(&mut rt, "t-cookies-refused"));
        // The next edit made clears the reason.
        assert!(rt.press_key("t-query-0-remove"));
        assert_eq!(
            taken().0.as_deref(),
            Some(REQUEST.replace("/cart?x=1", "/cart").as_str())
        );
        assert!(!has(&mut rt, "t-cookies-refused"));
    }
}

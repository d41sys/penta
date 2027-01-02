//! The message pair: a request and its response side by side, the one viewer every tool shows
//! an exchange in (History today; Logger, Site map, Organizer, Repeater, Intercept, Intruder
//! results and Findings evidence take it in stage 6).
//!
//! Both halves share one header: the title, the status line (the response's status, then its
//! time, protocol, size and connection as one aligned line of plain words), the views Pretty,
//! Headers, Raw and Hex, then the ones the message has ([`super::extra`]), in a segmented control that keeps its width, the wrap toggle (one
//! setting for every viewer, saved), Copy, and on the last half Hide. The halves touch: a
//! hairline between them and no gap.
//!
//! A half is read-only ([`Half::read`]: a laid-out [`DetailView`] side) or editable
//! ([`Half::edit`]): Raw is then the text field (long texts keep [`ui::bounded`]'s head and
//! tail), Headers is the Inspector over the text, Pretty and Hex show the text as it is now.
//! Both go through [`Pair`]; the caller owns a [`State`] and the data, the pair owns the
//! layout.
//!
//! ```ignore
//! Pair::new("history", &h.pair, |s| &mut s.history.pair)
//!     .width(width)
//!     .hide(|s, act| actions::hide_pair(s, act))
//!     .request(Half::read(&view, Which::Request, rev, "Reading the request…").status(status).marks(marks))
//!     .response(Half::read(&view, Which::Response, rev, "Reading the response…").status(status))
//!     .build(app, cx)
//! ```

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;

use weft::kit::{ContextMenu, ContextMenuModel, MenuOption};
use weft::{Act, Align, Builtin, ContextEvent, Cx, El, Theme, col, el, row};

use ui::FadeScroll;

use super::view::{self, DetailView, Keys, Mode, SideView};
use super::{Edits, InspectorState, OnText, StateOf, extra, jwt};
use crate::App;
use crate::host::Host;
use crate::panes::message::Message;
use ui::{self, Size, Tokens, space};

/// The setting that holds whether messages wrap, one for every viewer.
const WRAP_KEY: &str = "message.wrap";

/// A half's view menu is a select instead of segments below this width, and below
/// `FOLD_BELOW + FOLD_ACTIONS` when the tool adds controls of its own to the strip.
const FOLD_BELOW: f32 = 520.0;
const FOLD_ACTIONS: f32 = 240.0;
/// What one button of the tool's own takes of the strip.
const FOLD_BUTTON: f32 = 80.0;

/// Two halves sit side by side from this width each (the strip's title, views, wrap and Copy);
/// with controls of the tool's own in the strip, from the second.
const SIDE_MIN: f32 = 480.0;
const SIDE_MIN_OWN: f32 = 520.0;

/// Where the pane is too low for one half over the other, they sit side by side from this
/// width each: the strips fold their views, and both messages are read whole.
const SIDE_MIN_LOW: f32 = 320.0;

/// The least a pair keeps under what else a detail shows: in a low window the detail scrolls
/// to it instead of squeezing it.
pub const MIN_H: f32 = 200.0;

/// The request or the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    Request,
    Response,
}

impl Which {
    pub fn id(self) -> &'static str {
        match self {
            Which::Request => "request",
            Which::Response => "response",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Which::Request => "Request",
            Which::Response => "Response",
        }
    }
}

/// What a pane keeps for a pair: each half's view, whether lines wrap, the folded view menu
/// that is open and the Inspector's state of each half.
pub struct State {
    pub request: Mode,
    pub response: Mode,
    pub wrap: bool,
    /// The response shows its rendered view (a half that has one) instead of a mode.
    pub render: bool,
    /// The share of the height the request keeps when the halves stack (the divider's place).
    split: ui::SplitState,
    open: Option<Which>,
    pub(super) request_inspector: InspectorState,
    pub(super) response_inspector: InspectorState,
    /// The extra view each half was left on; shown on every message that has it.
    request_extra: Option<String>,
    response_extra: Option<String>,
    request_slot: RefCell<extra::Slot>,
    response_slot: RefCell<extra::Slot>,
}

impl Default for State {
    fn default() -> Self {
        State {
            request: Mode::Pretty,
            response: Mode::Pretty,
            wrap: false,
            render: false,
            split: ui::SplitState::default(),
            open: None,
            request_inspector: InspectorState::default(),
            response_inspector: InspectorState::default(),
            request_extra: None,
            response_extra: None,
            request_slot: RefCell::default(),
            response_slot: RefCell::default(),
        }
    }
}

impl State {
    pub fn mode(&self, which: Which) -> Mode {
        match which {
            Which::Request => self.request,
            Which::Response => self.response,
        }
    }

    fn extra(&self, which: Which) -> Option<&str> {
        match which {
            Which::Request => self.request_extra.as_deref(),
            Which::Response => self.response_extra.as_deref(),
        }
    }

    pub(super) fn slot(&self, which: Which) -> &RefCell<extra::Slot> {
        match which {
            Which::Request => &self.request_slot,
            Which::Response => &self.response_slot,
        }
    }

    /// The lines of the extra view `which` half shows, when it shows one.
    pub fn extra_view(&self, which: Which) -> Option<Arc<DetailView>> {
        let slot = self.slot(which).borrow();
        let (extra, current) = slot.find(self.extra(which)?)?;
        // While the next message's is read, there are no lines to find in.
        Some(if current {
            Arc::clone(&extra.view)
        } else {
            Arc::new(DetailView {
                request: SideView::default(),
                response: SideView::default(),
            })
        })
    }

    /// What `which` half shows of `view`, as find reads it: the lines of its extra view or of
    /// its mode, one per line of the list.
    pub fn find_text(&self, which: Which, view: &DetailView) -> String {
        let extra = self.extra_view(which);
        let (view, mode) = match &extra {
            Some(extra) => (&**extra, Mode::Pretty),
            None => (view, self.mode(which)),
        };
        match which {
            Which::Request => view.request.find_text(mode),
            Which::Response => view.response.find_text(mode),
        }
    }
}

type Get = fn(&mut App) -> &mut State;

/// Read the saved wrap setting into the pair's state: call once when the pane first shows.
pub fn load_wrap(app: &mut App, get: Get) {
    let Some(host) = app.host.clone() else { return };
    let saved = Host::history_setting(&host, WRAP_KEY.to_string());
    app.spawn(saved, move |app, _, saved| {
        if let Ok(Some(raw)) = saved {
            get(app).wrap = raw == "true";
        }
    });
}

fn set_wrap(app: &mut App, get: Get, on: bool) {
    get(app).wrap = on;
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        Host::save_history_setting(&host, WRAP_KEY.to_string(), on.to_string()),
        |app, _, result| {
            if let Err(e) = result {
                app.toast(
                    weft::kit::Tone::Danger,
                    crate::i18n::format("editor.wrap_not_saved", &[("e", &e)]),
                );
            }
        },
    );
}

/// How the status line reads: the response's status, the facts after it (time, protocol, size,
/// connection: plain words, in a fixed order) and a note that takes the room left (a failure's
/// reason, "waiting for the response").
#[derive(Clone, Debug, Default)]
pub struct Status {
    pub code: Option<u16>,
    pub facts: Vec<String>,
    pub note: Option<String>,
}

/// The status line: the code whole, then the facts that fit whole (`shown`), the full list in a
/// tooltip.
fn status_line(
    t: &Theme,
    key: &str,
    code: Option<u16>,
    (shown, full): (String, String),
) -> El<App> {
    let mut line = row()
        .key(format!("{key}-facts"))
        .w(0.0)
        // The strip's own spacer grows by 1: this takes the room, as the words of the strip.
        .grow(100.0)
        .align(Align::Center)
        .gap(space::MD)
        .tooltip(full);
    if let Some(code) = code {
        let words = format!("HTTP {code}");
        line = line.child(
            ui::text::data(t, words.clone())
                .key(format!("{key}-status"))
                .label(words)
                .color(ui::theme::status_color(t, Some(code)))
                .shrink(0.0),
        );
    }
    if !shown.is_empty() {
        line = line.child(
            ui::text::data_muted(t, shown)
                .key(format!("{key}-summary"))
                .shrink(0.0),
        );
    }
    line
}

/// The facts of `status` that fit in `room` px, whole and in order; what does not fit is left
/// out, never cut. The second is everything, for the tooltip.
fn fitting(size: f32, status: &Status, room: f32) -> (String, String) {
    let mut all: Vec<&str> = Vec::new();
    let note = status.note.as_deref();
    // Without a status to show, the note (why there is none) comes first.
    if status.code.is_none_or(|c| c == 0) {
        all.extend(note);
    }
    all.extend(status.facts.iter().map(String::as_str));
    if status.code.is_some_and(|c| c > 0) {
        all.extend(note);
    }
    let full = all.join("   ");
    let mut kept = String::new();
    for fact in all {
        let next = if kept.is_empty() {
            fact.to_string()
        } else {
            format!("{kept}   {fact}")
        };
        if ui::data_w(size, &next) > room {
            break;
        }
        kept = next;
    }
    (kept, full)
}

/// A failed send in one line: a name that does not resolve is told as that, not as the
/// resolver's record of its query.
pub fn failed_words(error: &str) -> String {
    match error
        .split_once("DNS resolution failed for '")
        .and_then(|(_, rest)| rest.split_once('\''))
    {
        Some((host, _)) => crate::i18n::format("editor.failed_resolve", &[("host", &host)]),
        None => crate::i18n::format("editor.failed", &[("error", &error)]),
    }
}

/// What a half shows.
enum Body<'a> {
    /// Words in the well: nothing to show yet.
    Empty(&'a str),
    /// Why there is nothing to show: the send or the exchange failed.
    Failed(&'a str),
    Read {
        view: Arc<DetailView>,
        rev: u64,
    },
    /// A message held as text, read-only.
    Text(&'a str),
    Edit {
        text: &'a str,
        scope: &'a str,
        on_text: OnText,
        /// The language the Raw view colours its text in; none: a plain text field.
        language: Option<&'static str>,
        /// Whether its conversion tags run.
        tags: bool,
    },
}

type Copy = Rc<dyn Fn(&App) -> String>;

/// What is done with text selected in a half's body.
type OnSelection = fn(&mut App, &str);

/// What a half shows instead of its message, built for the half's width.
type Instead<'a> = Box<dyn FnOnce(f32) -> El<App> + 'a>;

/// One half of a pair.
pub struct Half<'a> {
    body: Body<'a>,
    status: Status,
    marks: Option<ui::Marks>,
    menu: Option<Menu<'a>>,
    on_menu: Option<fn(&mut App, weft::Point)>,
    selection: Option<(String, OnSelection)>,
    copy: Option<Copy>,
    title: Option<String>,
    actions: Vec<El<App>>,
    /// The room the tool's own controls are given in the strip.
    reserve: f32,
    overlays: Vec<El<App>>,
    render: Option<El<App>>,
    held: Option<(&'a str, &'a [u8])>,
    foot: Option<El<App>>,
    instead: Option<Instead<'a>>,
}

/// A half's message menu: its model (the caller's) and the items, built only while it is open.
struct Menu<'a> {
    model: &'a ContextMenuModel,
    get: fn(&mut App) -> &mut ContextMenuModel,
    items: Vec<MenuOption<App>>,
}

impl<'a> Half<'a> {
    fn new(body: Body<'a>) -> Half<'a> {
        Half {
            body,
            status: Status::default(),
            marks: None,
            menu: None,
            on_menu: None,
            selection: None,
            copy: None,
            title: None,
            actions: Vec::new(),
            reserve: 0.0,
            overlays: Vec::new(),
            render: None,
            held: None,
            foot: None,
            instead: None,
        }
    }

    /// Nothing to show: `words` in the well (Select an exchange to inspect its request.).
    pub fn empty(words: &'a str) -> Half<'a> {
        Half::new(Body::Empty(words))
    }

    /// The words of an empty half report a failure, when `yes`: they are drawn as one.
    pub fn failed(mut self, yes: bool) -> Self {
        if let Body::Empty(words) = self.body
            && yes
        {
            self.body = Body::Failed(words);
        }
        self
    }

    /// A side of a laid-out message. `rev` moves whenever `view` is replaced. An empty side (no
    /// response) shows `words` instead.
    pub fn read(view: &Arc<DetailView>, which: Which, rev: u64, words: &'a str) -> Half<'a> {
        let side = match which {
            Which::Request => &view.request,
            Which::Response => &view.response,
        };
        if side.empty {
            return Half::empty(words);
        }
        let view = Arc::clone(view);
        let mut half = Half::new(Body::Read {
            view: Arc::clone(&view),
            rev,
        });
        half.copy = Some(Rc::new(move |_| {
            let side = match which {
                Which::Request => &view.request,
                Which::Response => &view.response,
            };
            side.raw.join("\n")
        }));
        half
    }

    /// A message held as `text`, read-only in every view. `copy` gives the whole text.
    pub fn text(text: &'a str, copy: impl Fn(&App) -> String + 'static) -> Half<'a> {
        let mut half = Half::new(Body::Text(text));
        half.copy = Some(Rc::new(copy));
        half
    }

    /// An editable message `text` (`scope` names which message, for [`ui::bounded`]). Edits of
    /// the Raw view and of the Inspector go to `on_text`. `copy` gives the whole text.
    pub fn edit(
        text: &'a str,
        scope: &'a str,
        on_text: impl Fn(&mut App, &mut Act, String) + Send + Sync + 'static,
        copy: impl Fn(&App) -> String + 'static,
    ) -> Half<'a> {
        let mut half = Half::new(Body::Edit {
            text,
            scope,
            on_text: Arc::new(on_text),
            language: None,
            tags: false,
        });
        half.copy = Some(Rc::new(copy));
        half
    }

    /// An editable half's Raw view coloured as `language` ("http"), with line numbers, in the
    /// kit's code editor; long texts keep [`ui::bounded`]'s head and tail as the plain field
    /// does. No effect on a read-only half.
    pub fn highlight(mut self, language: &'static str) -> Self {
        if let Body::Edit { language: l, .. } = &mut self.body {
            *l = Some(language);
        }
        self
    }

    /// Whether the conversion tags of an editable half's text run ([`proxy::tags`]): an edit in
    /// its Headers view then keeps them as they are typed.
    pub fn tags(mut self, on: bool) -> Self {
        if let Body::Edit { tags, .. } = &mut self.body {
            *tags = on;
        }
        self
    }

    /// The bytes the sender keeps for the body this text shows as `shown`: the extra views read
    /// them while the body is still that, not the text.
    pub fn held_body(mut self, shown: &'a str, bytes: &'a [u8]) -> Self {
        self.held = Some((shown, bytes));
        self
    }

    /// A title other than Request or Response ("Request, edited").
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Controls the half's tool adds to its header, before the wrap toggle.
    pub fn actions(mut self, actions: impl IntoIterator<Item = El<App>>) -> Self {
        self.actions.extend(actions);
        self.reserve = FOLD_ACTIONS;
        self
    }

    /// One button before [`Half::actions`]' controls, or alone: alone each takes a button's room,
    /// so the strip keeps its views side by side.
    pub fn button(mut self, button: Option<El<App>>) -> Self {
        if let Some(button) = button {
            self.actions.push(button);
            if self.reserve < FOLD_ACTIONS {
                self.reserve += FOLD_BUTTON;
            }
        }
        self
    }

    /// Something that floats over the half (a popover its actions open).
    pub fn overlay(mut self, overlay: Option<El<App>>) -> Self {
        self.overlays.extend(overlay);
        self
    }

    /// What stays under the half's text while that scrolls: a note on the whole message.
    pub fn foot(mut self, foot: Option<El<App>>) -> Self {
        self.foot = foot;
        self
    }

    /// Something else in the message's place, given the half's width: the strip keeps the
    /// status, Copy and the tool's controls, and leaves out the views and the wrap toggle, which
    /// are the message's.
    pub fn instead(mut self, body: Option<impl FnOnce(f32) -> El<App> + 'a>) -> Self {
        self.instead = body.map(|b| Box::new(b) as Instead<'a>);
        self
    }

    /// A rendered view of the half (a picture, an HTML outline): a fifth segment, Render, that
    /// shows `rendered` instead of the lines.
    pub fn render(mut self, rendered: El<App>) -> Self {
        self.render = Some(rendered);
        self
    }

    pub fn status(mut self, status: Status) -> Self {
        self.status = status;
        self
    }

    /// Find's matches over the half's text (read-only halves).
    pub fn marks(mut self, marks: Option<ui::Marks>) -> Self {
        self.marks = marks;
        self
    }

    /// The message menu the half opens: `model` is the caller's, `items` are built only while
    /// the menu is open (`model.is_open()`). It hangs on the body; where the body holds text
    /// fields (an edited half's Raw and Headers), on the header, so a right-click in a field
    /// is left to what is there without this menu.
    pub fn menu(
        mut self,
        model: &'a ContextMenuModel,
        get: fn(&mut App) -> &mut ContextMenuModel,
        items: Vec<MenuOption<App>>,
    ) -> Self {
        self.menu = Some(Menu { model, get, items });
        self
    }

    /// An item added to the menu a secondary click opens on text selected in the body, after
    /// Copy: `chosen` is given the selection.
    pub fn on_selection(mut self, label: impl Into<String>, chosen: OnSelection) -> Self {
        self.selection = Some((label.into(), chosen));
        self
    }

    /// As [`Self::menu`] for a caller that shows its menu itself: `open` is told where.
    pub fn on_menu(mut self, open: fn(&mut App, weft::Point)) -> Self {
        self.on_menu = Some(open);
        self
    }
}

/// A request and a response side by side, or the one half a message has (a held request).
pub struct Pair<'a> {
    key: &'a str,
    state: &'a State,
    get: Get,
    width: f32,
    request: Option<Half<'a>>,
    response: Option<Half<'a>>,
    hide: Option<super::headers::Submit>,
}

impl<'a> Pair<'a> {
    /// A pair whose keys start `key` (`<key>-request-mode`, `<key>-response-view`), over the
    /// caller's `state` (which `get` reaches in the app).
    pub fn new(key: &'a str, state: &'a State, get: Get) -> Pair<'a> {
        Pair {
            key,
            state,
            get,
            width: 0.0,
            request: None,
            response: None,
            hide: None,
        }
    }

    /// The width the pair has: under a pane's compact width the halves stack.
    pub fn width(mut self, width: f32) -> Self {
        self.width = width;
        self
    }

    /// Shows a Hide button at the end of the last half; the caller hides the pair.
    pub fn hide(mut self, f: impl Fn(&mut App, &mut Act) + 'static) -> Self {
        self.hide = Some(Rc::new(f));
        self
    }

    pub fn request(mut self, half: Half<'a>) -> Self {
        self.request = Some(half);
        self
    }

    pub fn response(mut self, half: Half<'a>) -> Self {
        self.response = Some(half);
        self
    }

    pub fn build(self, app: &App, cx: &Cx) -> El<App> {
        let t = cx.theme();
        let count = usize::from(self.request.is_some()) + usize::from(self.response.is_some());
        // Halves with controls of their own need more room each before they sit side by side.
        let own = [&self.request, &self.response]
            .into_iter()
            .flatten()
            .any(|h| h.reserve >= FOLD_ACTIONS);
        let lines = Tokens::of(t).parts == ui::Parts::Lines;
        // What parts the halves apart: a hairline in Lines, the kit's gap between tiles in
        // Surfaces.
        let sep = if lines { 1.0 } else { ui::DIVIDER };
        let width = self.width;
        let side_by_side = (width - sep) / count.max(1) as f32;
        let probe = format!("{}-pair-probe", self.key);
        let least_each = stacked_h(t);
        let least = count as f32 * least_each + sep;
        let low = ui::probed(cx, &probe).is_some_and(|(_, h)| h < least);
        let stacked = count > 1
            && !(low && side_by_side >= SIDE_MIN_LOW)
            && (ui::Size::of(self.width) == Size::Compact
                || side_by_side < if own { SIDE_MIN_OWN } else { SIDE_MIN });
        let half_w = if stacked || count < 2 {
            width
        } else {
            side_by_side
        };
        let key = self.key;
        let (state, get, hide) = (self.state, self.get, self.hide);
        let last = if self.response.is_some() {
            Which::Response
        } else {
            Which::Request
        };
        let mut halves = Vec::new();
        for (which, half) in [
            (Which::Request, self.request),
            (Which::Response, self.response),
        ] {
            if let Some(half) = half {
                let hide = hide.clone().filter(|_| which == last);
                halves.push(side(
                    (app, cx),
                    (key, state, get),
                    which,
                    half,
                    half_w,
                    hide,
                ));
            }
        }
        let mut halves = halves.into_iter();
        let (first, second) = (halves.next(), halves.next());
        let body = match (stacked, first, second) {
            (true, Some(first), Some(second)) => {
                // The halves share the pane's height with a divider the operator drags; under two
                // halves' least they scroll. The height is the scroll view's of the last frame.
                let scroll = format!("{key}-pair-scroll");
                let height = cx
                    .scroll(&scroll)
                    .map_or(least, |s| s.viewport.h)
                    .max(least);
                let split = ui::split(
                    format!("{key}-split"),
                    cx.text("editor.resize_pair"),
                    &state.split,
                    (width, height),
                )
                .axis(ui::Axis::Vertical)
                .min(least_each, least_each)
                .bounds(0.05, 0.95);
                col()
                    .fade_scroll_y(cx, &scroll, ui::Surface::Island)
                    .w_full()
                    .h_full()
                    .child(
                        split
                            .build(cx, first, second, move |app| &mut get(app).split)
                            .min_h(least),
                    )
            }
            (_, first, second) => {
                let mut inner = row().key(format!("{key}-halves"));
                for (i, half) in first.into_iter().chain(second).enumerate() {
                    if i > 0 {
                        let rule = if lines {
                            ui::vdivider(t)
                        } else {
                            el().w(ui::DIVIDER)
                        };
                        inner = inner.child(rule.shrink(0.0).key(format!("{key}-rule")));
                    }
                    inner = inner.child(half.w(0.0).grow(1.0).h_full());
                }
                inner.w_full().h_full()
            }
        };
        // Flush with its region: the halves are parts (tinted strip, body; tiles in Surfaces)
        // and this holds them as one part for the split.
        col()
            .key(format!("{key}-pair"))
            .w_full()
            .h_full()
            .child(ui::probe(&probe))
            .child(
                col()
                    .key(format!("{key}-pair-body"))
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .child(body),
            )
    }
}

/// Each half of a stacked pair is at least this high: a handful of lines under its header.
fn stacked_h(t: &Theme) -> f32 {
    let tk = Tokens::of(t);
    4.0 * tk.row_h + tk.block + tk.control_h
}

/// The labels of the views: the four, the message's extra ones, and Render when the half has
/// it.
fn labels(extras: &[Arc<extra::Extra>], render: bool) -> Vec<&str> {
    Mode::ALL
        .map(Mode::label)
        .into_iter()
        .chain(extras.iter().map(|e| e.label.as_str()))
        .chain(render.then_some("Render"))
        .collect()
}

/// What a header shows besides the views.
struct Head {
    title: String,
    status: Status,
    copy: Option<Copy>,
    actions: Vec<El<App>>,
    reserve: f32,
    extras: Arc<Vec<Arc<extra::Extra>>>,
    /// The extra view shown, by place in `extras`.
    chosen: Option<usize>,
    render: bool,
    /// Whether the half has a Wrap choice in the view it shows.
    wraps: bool,
    /// Whether the half shows its message, so that its views can be chosen.
    views: bool,
}

/// A half's strip actions: the status line (it takes the room left), the views, the tool's own
/// controls, wrap, Copy and Hide.
fn header(
    cx: &Cx,
    (key, state, get): (&str, &State, Get),
    which: Which,
    Head {
        title,
        status,
        copy,
        actions,
        reserve: own,
        extras,
        chosen,
        render,
        wraps,
        views,
    }: Head,
    width: f32,
    hide: Option<super::headers::Submit>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = which.id();
    let base = format!("{key}-{id}");
    // What the strip keeps besides the status: the title, the views (the menu when folded),
    // the tool's own controls, wrap, Copy and Hide, the gaps and the insets; a little over.
    let labels = labels(&extras, render);
    let strong = |words: &str| ui::text_w(tk.text.body.size, words) * 1.1;
    let segments: f32 = if views {
        labels.iter().map(|l| strong(l) + 24.0).sum()
    } else {
        0.0
    };
    // The least the strip holds with the views folded and the title cut away: the menu
    // button (its longest label and chevron), the icon buttons and the gaps. Copy is the
    // first to go when the strip is narrower.
    let menu_w = if views {
        labels.iter().map(|l| strong(l)).fold(0.0, f32::max) + 2.0 * space::MD + tk.icon + space::SM
    } else {
        0.0
    };
    let icons = 1.0 + f32::from(hide.is_some()) + f32::from(wraps);
    let least = 2.0 * tk.inset + menu_w + (32.0 + tk.gap) * icons + 3.0 * tk.gap + own;
    let copy = copy.filter(|_| width >= least);
    let items = 4.0 + f32::from(copy.is_some()) + f32::from(hide.is_some());
    let fixed = |views_w: f32| {
        2.0 * tk.inset
            + strong(&title)
            + views_w
            + own
            + 64.0
            + 32.0 * (f32::from(copy.is_some()) + f32::from(hide.is_some()))
            + tk.gap * items
            + 12.0
    };
    let code = status.code.filter(|&c| c > 0);
    let code_w = code.map_or(0.0, |c| {
        ui::data_w(tk.text.label.size, &format!("HTTP {c}")) + tk.gap
    });
    let mut folded = views && width < FOLD_BELOW + own;
    // The code is whole or it is not there: the views fold to their menu to make room for it.
    if views && !folded && width - fixed(segments) < code_w {
        folded = true;
    }
    let room = width - fixed(if folded { 100.0 } else { segments });
    // Too narrow for the code even with the views folded: it goes to the tooltip.
    let (code, room) = if room < code_w {
        (None, room)
    } else {
        (code, room - code_w)
    };
    let mut shown = fitting(tk.text.label.size, &status, room);
    if code.is_none()
        && let Some(c) = status.code.filter(|&c| c > 0)
    {
        shown.1 = format!("HTTP {c}   {}", shown.1);
    }
    let mut head = vec![status_line(t, &base, code, shown)];
    let mode = state.mode(which);
    let rendered = render && state.render;
    let at = if rendered {
        Some(Mode::ALL.len() + extras.len())
    } else {
        match chosen {
            Some(i) => Some(Mode::ALL.len() + i),
            None => Mode::ALL.iter().position(|&m| m == mode),
        }
    };
    let ids: Vec<String> = extras.iter().map(|e| e.id.clone()).collect();
    let size = if folded { Size::Compact } else { Size::Wide };
    let open = Some(which) == state.open;
    head.extend(views.then(|| {
        ui::segmented(
            &format!("{base}-mode"),
            cx.text(match which {
                Which::Request => "editor.request_view",
                Which::Response => "editor.response_view",
            }),
            labels,
        )
        .selected(at)
        .on_select(move |s: &mut App, _, i| {
            let st = get(s);
            st.open = None;
            st.render = i == Mode::ALL.len() + ids.len();
            // Under an extra view the mode is Pretty: what a message without it shows.
            let (mode, extra) = match Mode::ALL.get(i) {
                Some(&m) => (m, None),
                None => match ids.get(i - Mode::ALL.len()) {
                    Some(id) => (Mode::Pretty, Some(id.clone())),
                    None => return,
                },
            };
            match which {
                Which::Request => (st.request, st.request_extra) = (mode, extra),
                Which::Response => (st.response, st.response_extra) = (mode, extra),
            }
        })
        .fold(size, open, move |s: &mut App, on| {
            get(s).open = on.then_some(which);
        })
        .build(cx)
        .shrink(0.0)
    }));
    head.extend(actions);
    if wraps {
        head.push(
            ui::wrap_toggle(cx, &format!("{base}-wrap"), state.wrap, move |s, _, on| {
                set_wrap(s, get, on);
            })
            .shrink(0.0),
        );
    }
    if let Some(copy) = copy {
        head.push(
            ui::icon_button(
                cx,
                &format!("{base}-copy"),
                cx.text(match which {
                    Which::Request => "editor.copy_request",
                    Which::Response => "editor.copy_response",
                }),
                Builtin::Copy,
            )
            .on_press(move |s: &mut App, act| {
                act.copy(copy(s));
                s.toast(weft::kit::Tone::Neutral, s.text("editor.copied"));
            })
            .build(cx)
            .shrink(0.0),
        );
    }
    if let Some(hide) = hide {
        head.push(
            ui::icon_button(
                cx,
                &format!("{key}-hide"),
                cx.text("editor.hide_pair"),
                Builtin::Close,
            )
            .on_press(move |s: &mut App, act| hide(s, act))
            .build(cx)
            .shrink(0.0),
        );
    }
    ui::part::title_strip(t, &format!("{base}-strip"), Some(&title), None, None, head)
}

/// One half: its header over its body.
fn side(
    (app, cx): (&App, &Cx),
    (key, state, get): (&str, &State, Get),
    which: Which,
    half: Half,
    width: f32,
    hide: Option<super::headers::Submit>,
) -> El<App> {
    let Half {
        body,
        status,
        marks,
        menu,
        on_menu,
        selection,
        copy,
        title,
        actions,
        reserve,
        overlays,
        render,
        held,
        foot,
        instead,
    } = half;
    let title = title.unwrap_or_else(|| which.title().to_string());
    let mode = state.mode(which);
    let source = match &body {
        Body::Read { view, rev } => Some(extra::Source::Read(view, *rev)),
        Body::Text(text) | Body::Edit { text, .. } => Some(extra::Source::Text { text, held }),
        Body::Empty(_) | Body::Failed(_) => None,
    };
    let extras = extra::of(app, cx.language(), (state, get), which, source);
    let chosen = state
        .extra(which)
        .and_then(|id| extras.iter().position(|e| e.id == id));
    // Whether the chosen view is of this message yet.
    let ready = state.extra(which).is_some_and(|id| {
        let slot = state.slot(which).borrow();
        slot.find(id).is_some_and(|(_, current)| current)
    });
    let extras = Arc::new(extras);
    // An edited Raw text and the Inspector are fields the engine always wraps; only the
    // read-only views have a Wrap choice.
    let wraps = instead.is_none()
        && (!matches!(body, Body::Edit { .. }) || matches!(mode, Mode::Pretty | Mode::Hex));
    let head = Head {
        title,
        status,
        copy,
        actions,
        reserve,
        extras: Arc::clone(&extras),
        chosen,
        render: render.is_some(),
        wraps,
        views: instead.is_none(),
    };
    let mut head = header(cx, (key, state, get), which, head, width, hide);
    let fields = matches!(body, Body::Edit { .. }) && matches!(mode, Mode::Raw | Mode::Headers);
    let base = format!("{key}-{}", which.id());
    let shown = (render, state.render, chosen.and_then(|i| extras.get(i)));
    let body = match (instead, shown) {
        (Some(instead), _) => instead(width),
        (None, (Some(rendered), true, _)) => rendered,
        (None, (_, _, Some(_))) if !ready => view::empty(
            cx.theme(),
            &format!("{base}-view"),
            cx.text("editor.view.reading"),
        ),
        (None, (_, _, Some(shown))) => {
            let rev = shown.serial;
            let view = Arc::clone(&shown.view);
            lines(
                cx,
                &base,
                (view, which, rev),
                (Mode::Pretty, state.wrap),
                marks,
                None,
            )
        }
        _ => match body {
            Body::Empty(words) => view::empty(cx.theme(), &format!("{base}-view"), words),
            Body::Failed(words) => view::failed(cx.theme(), &format!("{base}-view"), words),
            Body::Read { view, rev } => {
                let jwt = jwt_of(state, get, which);
                lines(
                    cx,
                    &base,
                    (view, which, rev),
                    (mode, state.wrap),
                    marks,
                    jwt,
                )
            }
            Body::Text(text) => {
                let (view, rev) = text_view(&base, which, text);
                let jwt = jwt_of(state, get, which);
                lines(
                    cx,
                    &base,
                    (view, which, rev),
                    (mode, state.wrap),
                    marks,
                    jwt,
                )
            }
            Body::Edit {
                text,
                scope,
                on_text,
                language,
                tags,
            } => edit(
                cx,
                (key, state, get),
                which,
                (text, scope, tags),
                (on_text, language),
            ),
        },
    };
    // Inside the element that holds the message menu, so that a click on the selection opens
    // the selection's menu and not the message's.
    let mut body = match selection {
        Some((label, chosen)) => col().selectable().child(
            body.w_full()
                .grow(1.0)
                .min_h(0.0)
                .selection_action(label, move |s: &mut App, _, text| chosen(s, text)),
        ),
        None => body,
    };
    let hung = if fields { &mut head } else { &mut body };
    if let Some(open) = on_menu {
        let target = std::mem::replace(hung, el());
        *hung = target.on_context_menu_with(move |s: &mut App, _, ev: ContextEvent| open(s, ev.at));
    }
    if let Some(Menu { model, get, items }) = menu {
        let target = std::mem::replace(hung, el());
        *hung = ContextMenu::new(format!("{base}-menu"), target)
            .items(items)
            .bind(model, get)
            .build(cx);
    }
    let lines = Tokens::of(cx.theme()).parts == ui::Parts::Lines;
    // A hairline under the strip in Lines; the tile's fill is the strip's neighbour in Surfaces.
    ui::part(base)
        .bar(head)
        .body(
            lines
                .then(|| ui::divider(cx.theme()).shrink(0.0))
                .into_iter()
                .chain([body.w_full().grow(1.0).min_h(0.0)])
                .chain(foot),
        )
        .build(cx.theme())
        .children(overlays)
}

/// What a read-only request's JWT section keeps and where it keeps it.
fn jwt_of(state: &State, get: Get, which: Which) -> Option<(jwt::State, StateOf)> {
    (which == Which::Request).then(|| {
        let of: StateOf = Arc::new(move |s: &mut App| &mut get(s).request_inspector);
        (state.request_inspector.jwt.clone(), of)
    })
}

/// A laid-out side's lines in `mode`.
fn lines(
    cx: &Cx,
    base: &str,
    (view, which, rev): (Arc<DetailView>, Which, u64),
    (mode, wrap): (Mode, bool),
    marks: Option<ui::Marks>,
    jwt: Option<(jwt::State, StateOf)>,
) -> El<App> {
    let well = format!("{base}-view");
    let keys = Keys {
        scroll: format!("{well}-scroll"),
        list: format!("{well}-lines"),
        row: format!("{well}-l"),
        text: format!("{base}-t"),
        memo: format!("{base}-m"),
        well,
    };
    let version = view::version(rev, mode, wrap, cx.theme());
    view::message(
        cx,
        keys,
        view,
        which == Which::Request,
        (mode, wrap, version),
        marks,
        jwt,
    )
}

/// An editable half: Raw is the text field, Headers the Inspector over the text, and Pretty and
/// Hex the text as it is now.
fn edit(
    cx: &Cx,
    (key, state, get): (&str, &State, Get),
    which: Which,
    (text, scope, tags): (&str, &str, bool),
    (on_text, language): (OnText, Option<&'static str>),
) -> El<App> {
    let base = format!("{key}-{}", which.id());
    let mode = state.mode(which);
    match mode {
        Mode::Raw if language.is_some() => {
            let (field, scope) = (format!("{base}-edit"), scope.to_string());
            let shown = ui::bounded::shown(&field, &scope, text);
            let mut raw = col().key(format!("{base}-raw")).w_full().grow(1.0).h(0.0);
            if let Some(total) = shown.capped {
                raw = raw.child(ui::bounded::strip(cx, &field, &scope, total, None));
            }
            let on = Arc::clone(&on_text);
            let editor = weft::kit::CodeEditor::new(
                field.clone(),
                cx.text(match which {
                    Which::Request => "editor.request_text",
                    Which::Response => "editor.response_text",
                }),
                shown.head,
            )
            .language(language.unwrap_or("text"))
            .read_only(false)
            .on_change(move |s: &mut App, act, v: String| {
                on(s, act, ui::bounded::merged(&field, &scope, v))
            });
            raw.child(ui::code_editor(cx, &format!("{base}-edit"), editor))
        }
        Mode::Raw => {
            let on = Arc::clone(&on_text);
            ui::bounded_text_area(
                format!("{base}-edit"),
                cx.text(match which {
                    Which::Request => "editor.request_text",
                    Which::Response => "editor.response_text",
                }),
                scope,
                text,
            )
            .mono()
            .fill()
            .on_change(move |s: &mut App, act, v| on(s, act, v))
            .build(cx)
        }
        Mode::Headers => {
            let (st, msg) = match which {
                Which::Request => (
                    &state.request_inspector,
                    Message {
                        request: text.to_string(),
                        ..Message::default()
                    },
                ),
                Which::Response => (
                    &state.response_inspector,
                    Message {
                        response: Some(text.to_string()),
                        ..Message::default()
                    },
                ),
            };
            let edits = match which {
                Which::Request => Edits::new(st, move |s: &mut App| &mut get(s).request_inspector)
                    .on_request(move |s, act, t| on_text(s, act, t)),
                Which::Response => {
                    Edits::new(st, move |s: &mut App| &mut get(s).response_inspector)
                        .on_response(move |s, act, t| on_text(s, act, t))
                }
            };
            // The raw view's field: a code editor's is its input, a plain one's its area.
            let field = if language.is_some() { "input" } else { "area" };
            let selected = super::field::selected_text(cx, &format!("{base}-edit:{field}"), text);
            super::inspector(
                cx,
                &format!("{base}-inspector"),
                &msg,
                selected,
                Some(edits.tags(tags)),
            )
        }
        Mode::Pretty | Mode::Hex => {
            let (view, rev) = text_view(&base, which, text);
            lines(
                cx,
                &base,
                (view, which, rev),
                (mode, state.wrap),
                None,
                None,
            )
        }
    }
}

thread_local! {
    /// The laid-out views of edited texts by half (`<key>-<which>`), each with the hash of the
    /// text it was laid out from: a text is laid out again only when it changed.
    static LAID_OUT: RefCell<HashMap<String, (u64, Arc<DetailView>)>> =
        RefCell::new(HashMap::new());
}

/// `text` laid out as one side of a [`DetailView`], and a revision for the memos: from the
/// cache when the half's text has not changed since the last build.
fn text_view(base: &str, which: Which, text: &str) -> (Arc<DetailView>, u64) {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    let rev = h.finish();
    LAID_OUT.with(|c| {
        let mut c = c.borrow_mut();
        if let Some((have, view)) = c.get(base)
            && *have == rev
        {
            return (Arc::clone(view), rev);
        }
        let lf = text.replace("\r\n", "\n");
        let body = lf.split_once("\n\n").map_or("", |(_, b)| b);
        let side = SideView::new(&lf, body.as_bytes(), false);
        let view = Arc::new(match which {
            Which::Request => DetailView {
                request: side,
                response: SideView::default(),
            },
            Which::Response => DetailView {
                request: SideView::default(),
                response: side,
            },
        });
        c.insert(base.to_string(), (rev, Arc::clone(&view)));
        (view, rev)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::cell::RefCell;

    use weft::Runtime;

    use super::*;

    const REQUEST: &str = "POST /cart HTTP/1.1\nHost: shop.test\nX-Long: LONG\n\nq=1";
    const RESPONSE: &str = "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nok";

    thread_local! {
        static STATUS: RefCell<bool> = const { RefCell::new(false) };
        static EDITED: RefCell<Option<String>> = const { RefCell::new(None) };
        static EDITING: RefCell<bool> = const { RefCell::new(false) };
        static WIDTH: std::cell::Cell<f32> = const { std::cell::Cell::new(1200.0) };
    }

    fn view(app: &App, cx: &Cx) -> El<App> {
        let long = REQUEST.replace("LONG", &"x".repeat(400));
        let long: &'static str = Box::leak(long.into_boxed_str());
        let request = if EDITING.with(|e| *e.borrow()) {
            Half::edit(
                long,
                "scope",
                |_, _, t| EDITED.with(|e| *e.borrow_mut() = Some(t)),
                |_| String::new(),
            )
        } else {
            Half::text(long, |_| String::new())
        };
        let mut response = Half::text(RESPONSE, |_| String::new());
        let mut pair = Pair::new("t", &app.history.pair, |s| &mut s.history.pair);
        if STATUS.with(|s| *s.borrow()) {
            response = response.status(Status {
                code: Some(200),
                facts: vec!["2 B".into(), "41 ms".into(), "text/plain".into()],
                note: None,
            });
            pair = pair.hide(|_, _| {});
        }
        pair.width(WIDTH.get())
            .request(request)
            .response(response)
            .build(app, cx)
    }

    fn window(editing: bool) -> (tempfile::TempDir, Runtime<App>) {
        window_at(editing, 1200.0)
    }

    fn window_at(editing: bool, width: f32) -> (tempfile::TempDir, Runtime<App>) {
        WIDTH.set(width);
        EDITING.with(|e| *e.borrow_mut() = editing);
        EDITED.with(|e| *e.borrow_mut() = None);
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let rt = Runtime::new(App::new(&dir, true), view, (width, 700.0), 1.0, false);
        (temp, rt)
    }

    #[test]
    fn wrap_off_runs_lines_sideways_and_wrap_on_keeps_them_all_in_view() {
        let (_temp, mut rt) = window_at(false, 900.0);
        assert!(rt.press_key("t-request-mode:2"));
        for _ in 0..3 {
            rt.frame();
        }
        let sideways = rt.scroll_extent("t-request-view-scroll").unwrap().0;
        assert!(sideways > 0.0, "an unwrapped long line scrolls sideways");
        assert!(rt.press_key("t-request-wrap"));
        for _ in 0..3 {
            rt.frame();
        }
        assert_eq!(rt.scroll_extent("t-request-view-scroll").unwrap().0, 0.0);
        assert!(rt.tree().to_string().contains(&"x".repeat(400)));
        assert!(rt.press_key("t-request-wrap"));
        for _ in 0..3 {
            rt.frame();
        }
        let row = rt.rect_of("t-request-view-l2").unwrap();
        assert!(row.h < 24.0, "one line again: {}", row.h);
        assert!(rt.scroll_extent("t-request-view-scroll").unwrap().0 > 0.0);
    }

    #[test]
    fn an_editable_half_hands_its_edits_on_and_its_headers_are_the_inspector() {
        let (_temp, mut rt) = window(true);
        assert!(rt.press_key("t-request-mode:2"));
        assert!(rt.focus("t-request-edit:area"));
        assert!(rt.type_text("A"));
        assert!(EDITED.with(|e| e.borrow().as_deref().is_some_and(|t| t.contains('A'))));
        assert!(rt.press_key("t-request-mode:1"));
        assert!(
            rt.rect_of("t-request-inspector-req-headers-0-value")
                .is_some()
        );
        // The response half has no editor: its Raw view is lines.
        assert!(rt.press_key("t-response-mode:2"));
        assert!(rt.rect_of("t-response-edit").is_none());
    }
}

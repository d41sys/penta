//! Repeater: edit a raw request and send it again, in several tabs, each with its own history
//! of sends. The target field gives the
//! origin of a request whose line holds a path; Content-Length follows the body unless the
//! operator turns that off (then the text goes out byte for byte); every send goes through
//! [`Host::replay`](crate::host::Host::replay), which applies the operator scope policy. Tabs
//! are saved to the workspace in React's format, so both apps open the same ones.

mod compare;
mod curl;
mod dialog;
mod groups;
pub(crate) mod host;
mod prove;
mod race;
mod saved;
mod settings;
mod strip;
mod toolbar;
pub(crate) mod view;
pub(crate) mod wire;

use std::cell::RefCell;
use std::sync::Arc;

use domain::{AuthMacroRecord, HeaderList, SessionCookieRecord};
use proxy::race::LastByteRaceReport;
use proxy::replay::{ConnectionSlot, HttpVersion, RedirectChain, RedirectMode, RedirectStop};
use proxy::tags::TagError;
use proxy::{ReplayRequest, SnippetLang, generate_request_snippet};
use tokio::sync::oneshot;
use weft::Act;
use weft::kit::{ContextMenuModel, Tone};

use crate::App;
use crate::host::{Detail, SendSettings};
use crate::http_text::{parse_request, parse_tagged_request, request_text};
use crate::panes::Pane;
use crate::panes::editor::view::{DetailView, Mode};
use crate::panes::editor::{pair, tags};

pub use view::view;
use wire::{
    BodyLength, Draft, Filled, HeldBody, Prepared, content_length_mismatch, draft_from_request,
    fill, header_pairs, length_mismatch, origin_of, sync_content_length, target_origin,
};

/// Sends a tab keeps; the oldest go first (`MAX_REPEATER_HISTORY`).
const MAX_SENDS: usize = 50;
/// The target of a new tab when the workspace has no scope host (React's `defaultTargetUrl`).
const FALLBACK_TARGET: &str = "http://127.0.0.1:3000";
/// Requests one race sends by default, and its bounds.
const RACE_DEFAULT: usize = 10;
const RACE_MIN: usize = 2;
const RACE_MAX: usize = 32;
/// Seconds after the last edit that the tabs are saved (`SAVE_DELAY_MS`).
pub const SAVE_DELAY: f32 = 0.4;

/// Where a hop's response is: in hand, still to be read back from History, or gone from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restored {
    Live,
    Pending,
    Missing,
}

/// One response of a send's redirect chain.
#[derive(Debug, Clone, PartialEq)]
pub struct Hop {
    pub method: String,
    pub url: String,
    pub traffic_id: i64,
    pub status: u16,
    pub headers: HeaderList,
    /// The body as text; empty when it is binary.
    pub body_text: String,
    /// Exact body bytes.
    pub body: Arc<Vec<u8>>,
    pub body_len: usize,
    pub duration_ms: u64,
    pub version: Option<HttpVersion>,
    /// The request went out on the tab's kept connection; `None` when not known (a group
    /// send, or a send saved before this was kept).
    pub reused: Option<bool>,
    /// Why the body is only the start of the answer.
    pub cut: Option<String>,
    pub restored: Restored,
}

/// One send: the request as it was sent and what came back.
#[derive(Debug, Clone, PartialEq)]
pub struct Sent {
    pub sent_at_ms: i64,
    pub target: String,
    /// The editor's text, its conversion tags not run.
    pub raw: String,
    /// The tags of `raw` ran.
    pub tags: bool,
    pub hops: Vec<Arc<Hop>>,
    pub stop: RedirectStop,
    pub error: Option<String>,
}

impl Sent {
    fn of_chain(
        sent_at_ms: i64,
        target: String,
        (raw, tags): (String, bool),
        chain: RedirectChain,
    ) -> Sent {
        let hops = chain
            .hops
            .into_iter()
            .map(|h| {
                let r = h.response;
                Arc::new(Hop {
                    method: h.method,
                    url: h.url,
                    traffic_id: r.traffic_id,
                    status: r.status_code,
                    headers: r.headers,
                    body_text: r.body_utf8,
                    body_len: r.body.len(),
                    body: Arc::new(r.body),
                    duration_ms: r.duration_ms,
                    version: Some(r.http_version),
                    reused: Some(r.connection_reused),
                    cut: r.cut.map(|cut| cut.to_string()),
                    restored: Restored::Live,
                })
            })
            .collect();
        Sent {
            sent_at_ms,
            target,
            raw,
            tags,
            hops,
            stop: chain.stop,
            error: chain.error,
        }
    }
}

/// One Repeater tab.
#[derive(Debug)]
pub struct Tab {
    pub id: String,
    pub name: String,
    /// `scheme://host[:port]` that a request line holding a path is sent to.
    pub target: String,
    /// The raw request in the editor.
    pub text: String,
    /// The conversion tags of `text` run when it is sent. Off until a person turns it on: a
    /// captured request may hold text that only looks like a tag.
    pub tags: bool,
    pub held: Option<HeldBody>,
    pub redirect: RedirectMode,
    /// Cookies a redirect response sets go on to the next hop.
    pub redirect_cookies: bool,
    /// The response view shows compressed bodies unpacked.
    pub unpack: bool,
    pub http2: bool,
    pub auto_length: bool,
    /// Sends reuse the HTTP/1.1 connection the tab's last send left open.
    pub reuse_connection: bool,
    /// Race keeps to HTTP/1.1, a connection each, even where the server offers HTTP/2.
    pub race_http1: bool,
    /// The tab's own kept connection: never shared with another tab, and gone with the tab
    /// (closing it, or leaving the workspace, which drops every tab).
    pub connection: Arc<ConnectionSlot>,
    /// The [`groups::TabGroup`] this tab is in.
    pub group: Option<String>,
    pub sends: Vec<Sent>,
    /// The shown send.
    pub cursor: Option<usize>,
    /// The shown hop of the shown send; `None` shows the last.
    pub hop: Option<usize>,
    pub race: Option<Arc<LastByteRaceReport>>,
    /// Whether the response shows what differs from another send, and from which.
    compare: compare::Compare,
    /// See [`Tab::read`].
    read: RefCell<Option<Arc<TextRead>>>,
}

/// What a tab's text says of itself: its tags run once for each text, when it changes, and not
/// for each time the pane is drawn.
#[derive(Debug)]
struct TextRead {
    text: Arc<str>,
    of: (bool, bool, Option<usize>),
    /// How many tags ran; 0 while they are off.
    ran: Result<usize, TagError>,
    /// The Content-Length typed and the body's, when they differ and nothing keeps them in step.
    mismatch: Option<(u64, usize)>,
    /// It names tags that do not run.
    idle: bool,
}

impl TextRead {
    /// What the request's status line says.
    fn note(&self) -> Option<String> {
        let ran = match &self.ran {
            Ok(ran) => *ran,
            Err(why) => return Some(tags::say(why)),
        };
        if let Some((declared, actual)) = self.mismatch {
            return Some(crate::i18n::format(
                "repeater.length_mismatch",
                &[("declared", &declared), ("actual", &actual)],
            ));
        }
        match self.idle {
            true => Some(crate::i18n::text("tags.note.off")),
            false => tags::on_note(ran),
        }
    }
}

impl Tab {
    fn new(id: String, name: String) -> Tab {
        Tab {
            id,
            name,
            target: String::new(),
            text: String::new(),
            tags: false,
            held: None,
            redirect: RedirectMode::Never,
            redirect_cookies: true,
            unpack: true,
            http2: false,
            auto_length: true,
            reuse_connection: true,
            race_http1: false,
            connection: Arc::default(),
            group: None,
            sends: Vec::new(),
            cursor: None,
            hop: None,
            race: None,
            compare: compare::Compare::default(),
            read: RefCell::default(),
        }
    }

    /// A fresh tab for `default_target` (`createRepeaterTab`).
    fn blank(n: u64, default_target: &str) -> Tab {
        let mut tab = Tab::new(format!("rep-{n}"), format!("Request {n}"));
        (tab.target, tab.text) = draft_from_request("GET", default_target, &[], "");
        tab
    }

    /// Nothing typed and nothing sent since the tab was made (`isUntouchedRepeaterTab`).
    fn untouched(&self, default_target: &str) -> bool {
        let (target, text) = draft_from_request("GET", default_target, &[], "");
        self.sends.is_empty() && self.held.is_none() && self.target == target && self.text == text
    }

    fn draft(&self) -> Draft<'_> {
        Draft {
            text: &self.text,
            target: &self.target,
            auto_length: self.auto_length,
            tags: self.tags,
            held: self.held.as_ref(),
        }
    }

    /// Whether the editor still holds what `sent` was sent from.
    fn holds(&self, sent: &Sent) -> bool {
        sent.raw == self.text && sent.target == self.target && sent.tags == self.tags
    }

    /// Put `text` in the editor, its Content-Length set to the body it is sent with when that is
    /// kept in step. While its tags cannot run the length is not known, and stays.
    fn put_text(&mut self, text: String) {
        let filled = self.run_tags(&text);
        let fixed = match &filled {
            _ if !self.auto_length => None,
            None => sync_content_length(&text),
            Some(Ok(filled)) => BodyLength::of(filled).set_in(&text),
            Some(Err(_)) => None,
        };
        self.text = fixed.unwrap_or(text);
        let read = self.read_from(filled);
        self.read.replace(Some(Arc::new(read)));
    }

    /// [`Tab::put_text`] of the text it has, after a setting it depends on changed.
    fn reread(&mut self) {
        let text = std::mem::take(&mut self.text);
        self.put_text(text);
    }

    fn run_tags(&self, text: &str) -> Option<Result<Filled, TagError>> {
        self.tags
            .then(|| fill(text, self.held.as_ref(), !self.auto_length))
    }

    /// What `read` depends on besides the text.
    fn read_with(&self) -> (bool, bool, Option<usize>) {
        let held = self.held.as_ref().map(|held| held.bytes.len());
        (self.tags, self.auto_length, held)
    }

    fn read_from(&self, filled: Option<Result<Filled, TagError>>) -> TextRead {
        let typed = !self.auto_length;
        let (ran, mismatch) = match filled {
            None => {
                let found = || content_length_mismatch(&self.text, self.held.as_ref());
                (Ok(0), typed.then(found).flatten())
            }
            Some(Ok(filled)) => {
                let found = || length_mismatch(&filled.head, filled.body.len());
                (Ok(filled.tags), typed.then(found).flatten())
            }
            Some(Err(why)) => (Err(why), None),
        };
        TextRead {
            text: self.text.as_str().into(),
            of: self.read_with(),
            ran,
            mismatch,
            idle: !self.tags && proxy::tags::names_tag(&self.text),
        }
    }

    /// What the text says of itself, worked out when it is another one than the last time.
    fn read(&self) -> Arc<TextRead> {
        let mut held = self.read.borrow_mut();
        if let Some(read) = held.as_ref()
            && *read.text == *self.text
            && read.of == self.read_with()
        {
            return Arc::clone(read);
        }
        let read = Arc::new(self.read_from(self.run_tags(&self.text)));
        *held = Some(Arc::clone(&read));
        read
    }

    fn shown(&self) -> Option<&Sent> {
        self.cursor.and_then(|i| self.sends.get(i))
    }

    /// The shown hop: the chosen one, else the last.
    fn shown_hop(&self) -> Option<&Arc<Hop>> {
        let sent = self.shown()?;
        self.hop
            .and_then(|i| sent.hops.get(i))
            .or_else(|| sent.hops.last())
    }
}

/// A request another tool hands the Repeater.
struct Seed {
    target: String,
    text: String,
    held: Option<HeldBody>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Load {
    Idle,
    Loading,
    Loaded,
    /// Loading failed: the tabs here are not saved, so they cannot overwrite the saved ones.
    Failed,
}

/// What the pane is doing; one thing at a time, as React's `repAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    Send,
    Probe,
    Race,
    /// Several tabs going out together ([`groups::send_tabs`]).
    Group,
    /// A proof being checked or sent ([`prove`]).
    Prove,
}

/// The select that is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Open {
    History,
    Redirect,
    /// The request settings popover (redirects, HTTP version, Content-Length, race, probe,
    /// and the session cookie jar and auth macros).
    Settings,
    /// The send the shown answer is compared with.
    CompareWith,
    /// The masks of that comparison.
    CompareMasks,
}

pub const SNIPPETS: [(SnippetLang, &str); 5] = [
    (SnippetLang::Curl, "cURL"),
    (SnippetLang::PythonRequests, "Python"),
    (SnippetLang::JsFetch, "JavaScript"),
    (SnippetLang::GoNetHttp, "Go"),
    (SnippetLang::Httpie, "HTTPie"),
];

/// The Session & Macros view: the workspace's cookie jar and auth macros and the add forms.
#[derive(Default)]
pub struct Session {
    pub loaded: bool,
    pub cookies: Vec<SessionCookieRecord>,
    pub macros: Vec<AuthMacroRecord>,
    pub cookie_domain: String,
    pub cookie_name: String,
    pub cookie_value: String,
    pub macro_name: String,
    pub macro_url: String,
    pub macro_key: String,
}

pub struct State {
    pub(crate) tabs: Vec<Tab>,
    pub(crate) active: usize,
    /// Tab groups in the order made; a group's tabs sit next to each other in `tabs`.
    groups: Vec<groups::TabGroup>,
    /// Closed tabs, the newest last, for Reopen closed tab.
    closed: Vec<Tab>,
    /// The group whose menu is open, and the menu.
    group_menu: ContextMenuModel,
    menu_group: Option<String>,
    /// The group being renamed and its name so far.
    renaming_group: Option<(String, String)>,
    default_target: String,
    load: Load,
    seeds: Vec<Seed>,
    /// JSON last written to (or read from) the workspace.
    saved: Option<String>,
    /// Number of the last save started, and of the newest one written (shared with the
    /// writes, which can finish out of order).
    save_generation: u64,
    written: Arc<std::sync::Mutex<u64>>,
    /// Edits not yet saved: the view holds a timer that saves them [`SAVE_DELAY`] after the
    /// last one (`edit_rev` restarts it).
    pending_save: bool,
    edit_rev: u64,
    /// The (tab id, send time) whose hops are being read back from History.
    restoring: Option<(String, i64)>,
    busy: Option<Busy>,
    cancel: Option<oneshot::Sender<()>>,
    open: Option<Open>,
    /// The shared message pair's state: each half's view, wrap, the Inspector.
    pub(crate) pair: pair::State,
    /// The tab strip's scroll, as it last said so, and where a wheel turn is taking it.
    strip: strip::Scroll,
    /// The tab the strip last brought into view.
    revealed: Option<String>,
    /// The shown response laid out for the pair's views, with what it was laid out from.
    shown: std::cell::RefCell<Option<(u64, Arc<DetailView>)>>,
    /// The shown tab's comparison.
    compared: compare::Latest,
    /// What the request's menu acts on, while it is open.
    request_message: RefCell<Option<view::OpenMessage>>,
    race_count: String,
    snippet: usize,
    tab_menu: ContextMenuModel,
    menu_tab: Option<String>,
    /// The response's message menu.
    response_menu: ContextMenuModel,
    request_menu: ContextMenuModel,
    /// The race results' share of the pane while they are shown.
    race_split: ui::SplitState,
    /// The tab being renamed and its name so far.
    renaming: Option<(String, String)>,
    /// The From cURL dialog's command, while it is open.
    curl: Option<String>,
    /// The Prove… dialog, while it is open.
    prove: Option<prove::Form>,
    session: Session,
}

/// The pair's state with the request in Raw: that is where the editor is.
fn raw_request() -> pair::State {
    let mut state = pair::State::default();
    state.request = Mode::Raw;
    state
}

impl Default for State {
    fn default() -> Self {
        State {
            tabs: vec![Tab::blank(1, FALLBACK_TARGET)],
            active: 0,
            groups: Vec::new(),
            closed: Vec::new(),
            group_menu: ContextMenuModel::default(),
            menu_group: None,
            renaming_group: None,
            default_target: FALLBACK_TARGET.to_string(),
            load: Load::Idle,
            seeds: Vec::new(),
            saved: None,
            save_generation: 0,
            written: Arc::default(),
            pending_save: false,
            edit_rev: 0,
            restoring: None,
            busy: None,
            cancel: None,
            open: None,
            pair: raw_request(),
            strip: strip::Scroll::default(),
            revealed: None,
            shown: std::cell::RefCell::new(None),
            compared: compare::Latest::default(),
            request_message: RefCell::default(),
            race_count: RACE_DEFAULT.to_string(),
            snippet: 0,
            tab_menu: ContextMenuModel::default(),
            menu_tab: None,
            response_menu: ContextMenuModel::default(),
            request_menu: ContextMenuModel::default(),
            race_split: ui::SplitState::new(0.7),
            renaming: None,
            curl: None,
            prove: None,
            session: Session::default(),
        }
    }
}

impl State {
    pub(crate) fn tab(&self) -> Option<&Tab> {
        self.tabs.get(self.active)
    }

    fn tab_mut(&mut self) -> Option<&mut Tab> {
        self.tabs.get_mut(self.active)
    }

    fn tab_by_id(&mut self, id: &str) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    /// The number after the highest `rep-N` id (`nextRepTab`).
    fn next_n(&self) -> u64 {
        self.tabs
            .iter()
            .filter_map(|t| t.id.strip_prefix("rep-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            + 1
    }

    fn push_tab(&mut self, tab: Tab) {
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
    }

    /// Put `seed` in the active tab when it is untouched, else in a new one
    /// (`seedRepeaterTab`).
    fn apply_seed(&mut self, seed: Seed) {
        let fresh = self
            .tab()
            .is_some_and(|t| t.untouched(&self.default_target));
        if !fresh {
            let tab = Tab::blank(self.next_n(), &self.default_target);
            self.push_tab(tab);
        }
        if let Some(tab) = self.tab_mut() {
            tab.target = seed.target;
            tab.text = seed.text;
            tab.tags = false;
            tab.held = seed.held;
            tab.cursor = None;
            tab.hop = None;
        }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// `http://host` or `https://host:443` for a scope host (`guessScheme`).
fn scope_target(host: &str) -> String {
    let scheme = if host.ends_with(":443") || host.ends_with(":8443") {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{host}")
}

/// Runs when the Repeater pane becomes active: the first time, read the saved tabs.
pub fn opened(app: &mut App, _act: &mut Act) {
    if app.repeater.load != Load::Idle {
        return;
    }
    let Some(host) = app.host.clone() else {
        return;
    };
    app.repeater.load = Load::Loading;
    pair::load_wrap(app, |s| &mut s.repeater.pair);
    let tabs = host.load_repeater_tabs();
    let scope = host.scope_snapshot();
    app.spawn(
        async move { (tabs.await, scope.await) },
        |app, _, (tabs, scope)| {
            let r = &mut app.repeater;
            if let Some(host) = scope.allow_hosts().first().cloned() {
                let target = scope_target(&host);
                for tab in &mut r.tabs {
                    if tab.untouched(&r.default_target) {
                        (tab.target, tab.text) = draft_from_request("GET", &target, &[], "");
                    }
                }
                r.default_target = target;
            }
            match tabs {
                Ok(json) => {
                    if let Some(json) = json {
                        let saved = saved::deserialize(&json);
                        if !saved.tabs.is_empty() {
                            r.tabs = saved.tabs.into_iter().map(tab_of_saved).collect();
                            r.groups = saved.groups;
                            groups::normalize(r);
                            r.active = saved
                                .active
                                .and_then(|id| r.tabs.iter().position(|t| t.id == id))
                                .unwrap_or(0);
                        }
                        r.saved = Some(json);
                    }
                    r.load = Load::Loaded;
                }
                Err(e) => {
                    r.load = Load::Failed;
                    app.toast(
                        Tone::Danger,
                        app.format("repeater.tabs.load_failed", &[("error", &e)]),
                    );
                }
            }
            let seeds = std::mem::take(&mut app.repeater.seeds);
            for seed in seeds {
                app.repeater.apply_seed(seed);
            }
            changed(app);
        },
    );
}

fn tab_of_saved(s: saved::SavedTab) -> Tab {
    Tab {
        held: s.held,
        redirect: s.redirect,
        redirect_cookies: s.redirect_cookies,
        unpack: s.unpack,
        group: s.group,
        auto_length: s.auto_length,
        http2: s.http2,
        reuse_connection: s.reuse_connection,
        race_http1: s.race_http1,
        sends: s.sends,
        cursor: s.cursor,
        target: s.target,
        text: s.raw,
        tags: s.tags,
        compare: s.compare,
        ..Tab::new(s.id, s.name)
    }
}

fn seed(app: &mut App, act: &mut Act, seed: Seed) {
    if app.repeater.load == Load::Loading || app.repeater.load == Load::Idle {
        app.repeater.seeds.push(seed);
    } else {
        app.repeater.apply_seed(seed);
        changed(app);
    }
    app.open_pane(act, Pane::Repeater);
}

/// Put the request of a History exchange into a Repeater tab (the active one when it is
/// untouched, else a new one) and open the Repeater pane.
pub fn load_from_history(app: &mut App, act: &mut Act, detail: &Detail) {
    let body = parse_request(&detail.request_text)
        .map(|p| p.body)
        .unwrap_or_default();
    let (target, text) = draft_from_request(
        &detail.record.method,
        &detail.url,
        &header_pairs(&detail.request_headers),
        &body,
    );
    let held = HeldBody {
        text: body,
        bytes: detail.request_body.to_vec(),
    };
    seed(
        app,
        act,
        Seed {
            target,
            text,
            held: Some(held),
        },
    );
}

/// Put a raw request for `url` (e.g. from Intercept) into a Repeater tab, sending `body` as
/// its exact bytes while the editor's body is unedited, and open the Repeater pane.
pub fn load_request(app: &mut App, act: &mut Act, url: &str, request_text: String, body: Vec<u8>) {
    let held = parse_request(&request_text).ok().map(|p| HeldBody {
        text: p.body,
        bytes: body,
    });
    seed(
        app,
        act,
        Seed {
            target: origin_of(url).to_string(),
            text: request_text,
            held,
        },
    );
}

/// The tabs changed: read the text that is now shown, read back the shown send if needed, bring
/// its comparison up to date, and save [`SAVE_DELAY`] after the last change (the timer is in the
/// view).
fn changed(app: &mut App) {
    if let Some(tab) = app.repeater.tab() {
        tab.read();
    }
    compare::refresh(app);
    if app.repeater.load != Load::Loaded {
        return;
    }
    restore_shown(app);
    app.repeater.pending_save = true;
    app.repeater.edit_rev += 1;
}

/// Save the tabs now when they differ from what was last saved. Runs from the save timer,
/// when a send starts and when its result lands, when a tab closes and when the pane leaves
/// the window. Saves are numbered, so the newest state is the one that stays written whatever
/// order the writes finish in.
pub fn flush(app: &mut App) {
    if let Some((_, save)) = start_save(app, false) {
        app.spawn(save, move |app, _, result| saved(app, result));
    }
}

/// [`flush`], waiting for the write to finish: for the window closing and the app quitting,
/// when nothing runs after the handler. A save [`flush`] started may not be written yet (a send
/// that just landed is saved that way), and nothing waits for it after this: then the tabs are
/// written again here.
pub fn flush_and_wait(app: &mut App) {
    let r = &app.repeater;
    let unwritten = *r
        .written
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        < r.save_generation;
    if let Some((host, save)) = start_save(app, unwritten) {
        let result = host.runtime().block_on(save);
        saved(app, result);
    }
}

/// Number and start the write of the tabs, when they changed since the last one or `force`.
fn start_save(
    app: &mut App,
    force: bool,
) -> Option<(
    Arc<crate::host::Host>,
    impl Future<Output = Result<(), String>> + Send + use<>,
)> {
    if app.repeater.load != Load::Loaded {
        return None;
    }
    app.repeater.pending_save = false;
    let host = app.host.clone()?;
    let r = &mut app.repeater;
    let active = r.tab().map(|t| t.id.as_str());
    let json = saved::serialize(&r.tabs, &r.groups, active);
    if !force && r.saved.as_deref() == Some(json.as_str()) {
        return None;
    }
    r.save_generation += 1;
    let save = host.save_repeater_tabs(json.clone(), r.save_generation, Arc::clone(&r.written));
    r.saved = Some(json);
    Some((host, save))
}

/// A write failed: say so, and try again after the next edit's delay.
fn saved(app: &mut App, result: Result<(), String>) {
    if let Err(e) = result {
        app.repeater.saved = None;
        app.repeater.pending_save = true;
        app.repeater.edit_rev += 1;
        app.toast(
            Tone::Danger,
            app.format("repeater.tabs.save_failed", &[("error", &e)]),
        );
    }
}

/// Read the saved responses of the shown send, and of the one it is compared with, back from
/// History.
fn restore_shown(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let r = &mut app.repeater;
    if r.restoring.is_some() {
        return;
    }
    let Some(tab) = r.tab() else { return };
    let pending = |sent: &&Sent| sent.hops.iter().any(|h| h.restored == Restored::Pending);
    let needed = [tab.shown(), compare::base(tab)];
    let Some(sent) = needed.into_iter().flatten().find(pending) else {
        return;
    };
    let key = (tab.id.clone(), sent.sent_at_ms);
    let reads: Vec<_> = sent
        .hops
        .iter()
        .map(|h| host.stored_response(h.traffic_id))
        .collect();
    r.restoring = Some(key.clone());
    app.spawn(
        async move {
            let mut out = Vec::with_capacity(reads.len());
            for read in reads {
                out.push(read.await);
            }
            out
        },
        move |app, _, responses| {
            let r = &mut app.repeater;
            r.restoring = None;
            let (id, at) = key;
            let Some(sent) = r
                .tab_by_id(&id)
                .and_then(|t| t.sends.iter_mut().find(|s| s.sent_at_ms == at))
            else {
                return;
            };
            for (hop, stored) in sent.hops.iter_mut().zip(responses) {
                let h = Arc::make_mut(hop);
                match stored {
                    Some(stored) => {
                        h.status = stored.status;
                        h.headers = stored.headers;
                        h.body_len = stored.body.len();
                        h.body = Arc::new(stored.body);
                        h.body_text = stored.body_text;
                        h.cut = stored.cut;
                        h.restored = Restored::Live;
                    }
                    None => h.restored = Restored::Missing,
                }
            }
            restore_shown(app);
            compare::refresh(app);
        },
    );
}

fn new_tab(app: &mut App) {
    let r = &mut app.repeater;
    let tab = Tab::blank(r.next_n(), &r.default_target);
    r.push_tab(tab);
    changed(app);
}

fn select_tab(app: &mut App, at: usize) {
    if at < app.repeater.tabs.len() {
        app.repeater.active = at;
        app.repeater.open = None;
        changed(app);
    }
}

fn close_tab(app: &mut App, id: &str) {
    if app.repeater.tabs.len() > 1 {
        groups::close_tabs(app, |t| t.id == id);
    }
}

fn close_others(app: &mut App, id: &str) {
    groups::close_tabs(app, |t| t.id != id);
}

fn duplicate_tab(app: &mut App, id: &str) {
    let r = &mut app.repeater;
    let Some(at) = r.tabs.iter().position(|t| t.id == id) else {
        return;
    };
    let n = r.next_n();
    let src = &r.tabs[at];
    let copy = Tab {
        target: src.target.clone(),
        text: src.text.clone(),
        tags: src.tags,
        held: src.held.clone(),
        redirect: src.redirect,
        redirect_cookies: src.redirect_cookies,
        unpack: src.unpack,
        http2: src.http2,
        auto_length: src.auto_length,
        reuse_connection: src.reuse_connection,
        race_http1: src.race_http1,
        group: src.group.clone(),
        // The copy starts with no sends: the chosen one is not among them.
        compare: compare::Compare {
            with: compare::With::Previous,
            ..src.compare.clone()
        },
        ..Tab::new(format!("rep-{n}"), format!("{} copy", src.name))
    };
    r.tabs.insert(at + 1, copy);
    r.active = at + 1;
    changed(app);
}

fn move_tab(app: &mut App, id: &str, delta: isize) {
    let r = &mut app.repeater;
    let Some(at) = r.tabs.iter().position(|t| t.id == id) else {
        return;
    };
    let Some(to) = at.checked_add_signed(delta).filter(|&to| to < r.tabs.len()) else {
        return;
    };
    let active_id = r.tab().map(|t| t.id.clone());
    r.tabs.swap(at, to);
    groups::normalize(r);
    r.active = active_id
        .and_then(|a| r.tabs.iter().position(|t| t.id == a))
        .unwrap_or(0);
    changed(app);
}

/// Show the name field of tab `id`, with the focus in it.
fn start_rename(app: &mut App, act: &mut Act, id: &str) {
    let Some(tab) = app.repeater.tabs.iter().find(|t| t.id == id) else {
        return;
    };
    app.repeater.renaming = Some((tab.id.clone(), tab.name.clone()));
    act.focus("repeater-rename:input");
}

fn commit_rename(app: &mut App) {
    let Some((id, name)) = app.repeater.renaming.take() else {
        return;
    };
    let name = name.trim();
    if name.is_empty() {
        return;
    }
    if let Some(tab) = app.repeater.tab_by_id(&id) {
        tab.name = name.to_string();
    }
    changed(app);
}

pub(crate) fn set_text(app: &mut App, text: &str) {
    let Some(tab) = app.repeater.tab_mut() else {
        return;
    };
    tab.put_text(text.to_string());
    changed(app);
}

/// Run the tab's conversion tags when it is sent, or send them as they are typed.
fn set_tags(app: &mut App, on: bool) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.tags = on;
        tab.reread();
    }
    changed(app);
}

/// Show what a send of the tab puts on the wire, before it is sent.
fn preview(app: &mut App) {
    let Some(tab) = app.repeater.tab() else {
        return;
    };
    let shown = tab.draft().prepare().map(|p| {
        let (head, body) = p.on_wire();
        tags::Shown::of(&head, body, p.varies.is_some())
    });
    app.tag_preview = Some(tags::Preview {
        title: "tags.preview.request",
        shown,
    });
}

fn set_target(app: &mut App, target: &str) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.target = target.to_string();
    }
    changed(app);
}

fn set_redirect(app: &mut App, mode: RedirectMode) {
    app.repeater.open = None;
    if let Some(tab) = app.repeater.tab_mut() {
        tab.redirect = mode;
    }
    changed(app);
}

fn toggle_http2(app: &mut App) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.http2 = !tab.http2;
    }
    changed(app);
}

fn toggle_race_http1(app: &mut App) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.race_http1 = !tab.race_http1;
    }
    changed(app);
}

/// Turning reuse off closes the connection the tab kept.
fn toggle_reuse_connection(app: &mut App) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.reuse_connection = !tab.reuse_connection;
        tab.connection.clear();
    }
    changed(app);
}

fn toggle_redirect_cookies(app: &mut App) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.redirect_cookies = !tab.redirect_cookies;
    }
    changed(app);
}

fn toggle_unpack(app: &mut App) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.unpack = !tab.unpack;
    }
    changed(app);
}

/// Turning updates back on fixes the Content-Length the text has.
fn toggle_auto_length(app: &mut App) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.auto_length = !tab.auto_length;
        tab.reread();
    }
    changed(app);
}

/// The request the editor holds, as a send would read it; errors are toasted.
fn read_request(app: &mut App) -> Option<ReplayRequest> {
    let draft = Draft {
        auto_length: true,
        ..app.repeater.tab()?.draft()
    };
    match draft.prepare() {
        Ok(p) => Some(p.request),
        Err(e) => {
            app.toast(Tone::Danger, e);
            None
        }
    }
}

fn send(app: &mut App) {
    if app.repeater.busy.is_some() {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    let Some(tab) = app.repeater.tab_mut() else {
        return;
    };
    let id = tab.id.clone();
    let target = tab.target.clone();
    let Prepared {
        request, raw, text, ..
    } = match tab.draft().prepare() {
        Ok(prepared) => prepared,
        Err(e) => {
            app.toast(Tone::Danger, e);
            return;
        }
    };
    if let Some(text) = text {
        tab.text = text;
        tab.read();
    }
    let from = (tab.text.clone(), tab.tags);
    let replay = host::caught(host.replay(request, raw, send_settings(tab)));
    let (cancel, cancelled) = oneshot::channel::<()>();
    app.repeater.cancel = Some(cancel);
    app.repeater.busy = Some(Busy::Send);
    flush(app);
    let sent_at = now_ms();
    let run = async move {
        tokio::select! {
            result = replay => result,
            _ = cancelled => Err("Request cancelled".to_string()),
        }
    };
    app.spawn(run, move |app, _, result| {
        let r = &mut app.repeater;
        r.busy = None;
        r.cancel = None;
        let Some(tab) = r.tab_by_id(&id) else {
            return;
        };
        let sent = match result {
            Ok(chain) => Sent::of_chain(sent_at, target, from, chain),
            Err(e) => Sent {
                sent_at_ms: sent_at,
                target,
                raw: from.0,
                tags: from.1,
                hops: Vec::new(),
                stop: RedirectStop::Failed,
                error: Some(e),
            },
        };
        tab.sends.push(sent);
        if tab.sends.len() > MAX_SENDS {
            tab.sends.remove(0);
        }
        tab.cursor = Some(tab.sends.len() - 1);
        tab.hop = None;
        changed(app);
        // A send's result is saved as it lands, not after the edit delay.
        flush(app);
    });
}

/// How `tab` sends: its redirect and HTTP/2 settings, and its own connection slot while it
/// reuses connections.
fn send_settings(tab: &Tab) -> SendSettings {
    SendSettings {
        redirect: tab.redirect,
        redirect_cookies: tab.redirect_cookies,
        http2: tab.http2,
        connection: tab.reuse_connection.then(|| Arc::clone(&tab.connection)),
    }
}

fn cancel(app: &mut App) {
    if let Some(cancel) = app.repeater.cancel.take() {
        // The send may have just finished; then there is nothing to cancel.
        let _ = cancel.send(());
    }
}

/// Show send `at`, with the request it sent in the editor.
fn show_send(app: &mut App, at: usize) {
    app.repeater.open = None;
    let Some(tab) = app.repeater.tab_mut() else {
        return;
    };
    let Some(sent) = tab.sends.get(at) else {
        return;
    };
    tab.target = sent.target.clone();
    tab.text = sent.raw.clone();
    tab.tags = sent.tags;
    tab.cursor = Some(at);
    tab.hop = None;
    changed(app);
}

fn step(app: &mut App, delta: isize) {
    let Some(next) = app
        .repeater
        .tab()
        .and_then(|t| t.cursor)
        .and_then(|c| c.checked_add_signed(delta))
    else {
        return;
    };
    show_send(app, next);
}

fn show_hop(app: &mut App, at: usize) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.hop = Some(at);
    }
    compare::refresh(app);
}

/// The race size field as a count (`clampRaceCount`).
fn race_count(text: &str) -> usize {
    text.trim()
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
        .map_or(RACE_DEFAULT, |n| {
            (n.floor().max(0.0) as usize).clamp(RACE_MIN, RACE_MAX)
        })
}

fn race(app: &mut App) {
    if app.repeater.busy.is_some() {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    let count = race_count(&app.repeater.race_count);
    // Each copy is made on its own, so a UUID or random value made by a tag is its own too.
    let mut requests = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(request) = read_request(app) else {
            return;
        };
        requests.push(request);
    }
    let Some((id, over_http1)) = app.repeater.tab().map(|t| (t.id.clone(), t.race_http1)) else {
        return;
    };
    app.repeater.race_count = count.to_string();
    app.repeater.busy = Some(Busy::Race);
    let run = host::caught(host.race(requests, over_http1));
    app.spawn(run, move |app, _, result| {
        app.repeater.busy = None;
        match result {
            Ok(report) => {
                if let Some(tab) = app.repeater.tab_by_id(&id) {
                    tab.race = Some(Arc::new(report));
                }
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("repeater.race.failed", &[("error", &e)]),
            ),
        }
    });
}

fn close_race(app: &mut App) {
    if let Some(tab) = app.repeater.tab_mut() {
        tab.race = None;
    }
}

fn probe(app: &mut App) {
    if app.repeater.busy.is_some() {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    let Some(request) = read_request(app) else {
        return;
    };
    app.repeater.busy = Some(Busy::Probe);
    app.spawn(host::caught(host.probe(request.url)), |app, _, result| {
        app.repeater.busy = None;
        match result {
            Ok(res) => {
                let title = res
                    .title
                    .clone()
                    .unwrap_or_else(|| app.text("repeater.probe.no_title"));
                let tech = if res.detected_tech.is_empty() {
                    app.text("repeater.probe.no_tech")
                } else {
                    res.detected_tech.join(", ")
                };
                app.toast(
                    Tone::Neutral,
                    app.format(
                        "repeater.probe.result",
                        &[
                            ("url", &res.url),
                            ("status", &res.status_code),
                            ("title", &title),
                            ("tech", &tech),
                        ],
                    ),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("repeater.probe.blocked", &[("error", &e)]),
            ),
        }
    });
}

fn copy_code(app: &mut App, act: &mut Act) {
    let Some(request) = read_request(app) else {
        return;
    };
    let (lang, label) = SNIPPETS[app.repeater.snippet.min(SNIPPETS.len() - 1)];
    let snippet = generate_request_snippet(&request, lang, true);
    act.copy(snippet);
    app.toast(
        Tone::Success,
        app.format("repeater.snippet_copied", &[("language", &label)]),
    );
}

/// Open a new tab with the request of a curl command.
fn import_curl(app: &mut App) {
    let Some(command) = app.repeater.curl.as_deref() else {
        return;
    };
    let Ok(parsed) = curl::parse_curl(command) else {
        return;
    };
    let req = parsed.request;
    let (target, text) = draft_from_request(&req.method, &req.url, &req.headers, &req.body);
    let r = &mut app.repeater;
    r.curl = None;
    let mut tab = Tab::blank(r.next_n(), &r.default_target);
    tab.target = target;
    // A new tab updates Content-Length, so the text has the one its body needs.
    tab.text = sync_content_length(&text).unwrap_or(text);
    r.push_tab(tab);
    changed(app);
}

/// Read the cookie jar and macros for the Session & Macros view.
fn refresh_session(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let r = &mut app.repeater;
    if !r.session.loaded {
        r.session.loaded = true;
        r.session.cookie_domain = "127.0.0.1".to_string();
        r.session.cookie_name = "session".to_string();
        r.session.macro_name = "Refresh JWT".to_string();
        r.session.macro_url = format!("{}/api/login", r.default_target);
        r.session.macro_key = "token".to_string();
    }
    let cookies = host.session_cookies();
    let macros = host.auth_macros();
    app.spawn(
        async move { (cookies.await, macros.await) },
        |app, _, (cookies, macros)| match (cookies, macros) {
            (Ok(cookies), Ok(macros)) => {
                app.repeater.session.cookies = cookies;
                app.repeater.session.macros = macros;
            }
            (Err(e), _) | (_, Err(e)) => app.toast(Tone::Danger, e),
        },
    );
}

fn add_cookie(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &app.repeater.session;
    let (domain, name) = (s.cookie_domain.trim(), s.cookie_name.trim());
    if name.is_empty() {
        return;
    }
    let run =
        host.upsert_session_cookie(domain.to_string(), name.to_string(), s.cookie_value.clone());
    app.spawn(run, |app, _, result| match result {
        Ok(_) => {
            app.repeater.session.cookie_value.clear();
            refresh_session(app);
        }
        Err(e) => app.toast(
            Tone::Danger,
            app.format("repeater.cookie.save_failed", &[("error", &e)]),
        ),
    });
}

fn save_macro(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &app.repeater.session;
    let (name, url) = (s.macro_name.trim(), s.macro_url.trim());
    let rec = AuthMacroRecord {
        id: format!("macro-{}", now_ms()),
        name: name.to_string(),
        login_method: "POST".to_string(),
        login_url: url.to_string(),
        login_body: "{}".to_string(),
        extract_kind: "json_key".to_string(),
        extract_pattern: s.macro_key.trim().to_string(),
        inject_header: "Authorization".to_string(),
        inject_prefix: "Bearer ".to_string(),
        enabled: true,
        updated_at_ms: now_ms(),
    };
    app.spawn(host.upsert_auth_macro(rec), |app, _, result| match result {
        Ok(_) => refresh_session(app),
        Err(e) => app.toast(
            Tone::Danger,
            app.format("repeater.macro.save_failed", &[("error", &e)]),
        ),
    });
}

/// Run a macro's login and put the header it yields into the active tab's request.
fn run_macro(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else { return };
    let Some(tab_id) = app.repeater.tab().map(|t| t.id.clone()) else {
        return;
    };
    app.spawn(host.run_auth_macro(id), move |app, _, result| {
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(e) => {
                app.toast(
                    Tone::Danger,
                    app.format("repeater.macro.run_failed", &[("error", &e)]),
                );
                return;
            }
        };
        let Some(tab) = app.repeater.tab_by_id(&tab_id) else {
            return;
        };
        match with_header(
            (&tab.text, tab.tags),
            &tab.target,
            &outcome.inject_header,
            &outcome.inject_value,
        ) {
            Ok(text) => {
                tab.text = text;
                app.toast(
                    Tone::Success,
                    app.format(
                        "repeater.macro.refreshed",
                        &[("header", &outcome.inject_header)],
                    ),
                );
                changed(app);
            }
            Err(e) => app.toast(Tone::Danger, e),
        }
    });
}

/// `raw` with header `name` set to `value`, and a Host header when it has none. In a request
/// whose tags run, `value` is written so that none runs in it.
fn with_header(
    (raw, tags): (&str, bool),
    target: &str,
    name: &str,
    value: &str,
) -> Result<String, String> {
    let mut parsed = if tags {
        let mut parsed = parse_tagged_request(raw)?;
        parsed.headers.set(name, proxy::tags::escape(value));
        parsed
    } else {
        let mut parsed = parse_request(raw)?;
        parsed.headers.set(name, value);
        parsed
    };
    if !parsed.headers.contains("host") {
        let url = if parsed.target.starts_with('/') {
            target_origin(target).unwrap_or_default()
        } else {
            parsed.target.clone()
        };
        let host_port = origin_of(&url)
            .split_once("://")
            .map_or("", |(_, h)| h)
            .to_string();
        let mut headers = HeaderList::new();
        headers.push("Host", host_port);
        for (n, v) in parsed.headers.iter() {
            headers.push(n, v);
        }
        parsed.headers = headers;
    }
    Ok(request_text(&parsed))
}

/// The active tab's raw request, for find and replace.
pub(crate) fn find_request(app: &App) -> Option<&str> {
    app.repeater.tab().map(|t| t.text.as_str())
}

/// The header's sub-tabs (`panes::subtabs`): none; the request tabs are the pane's documents
/// and stay in its own strip.
pub fn subtabs(_app: &App) -> Vec<ui::SubTab> {
    Vec::new()
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(_app: &mut App, _index: usize) {}

/// The island header's tools (`toolbar::header_tools`).
pub fn header_actions(app: &App, cx: &weft::Cx) -> ui::HeaderTools<App> {
    toolbar::header_tools(app, cx)
}

/// Load `msg` into this tool and show it (`panes::message::send`): its request goes into a
/// tab (the active one when untouched, else a new one) aimed at its origin, its body sent as
/// the exact bytes while the editor's body is unedited.
pub fn receive(app: &mut App, act: &mut Act, msg: &super::message::Message) {
    let body = msg.request_body.clone().unwrap_or_else(|| {
        parse_request(&msg.request)
            .map(|p| p.body.into_bytes())
            .unwrap_or_default()
    });
    load_request(app, act, &msg.url, msg.request.clone(), body);
}

#[cfg(test)]
mod tag_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn race_counts_are_clamped() {
        assert_eq!(race_count("10"), 10);
        assert_eq!(race_count("1"), 2);
        assert_eq!(race_count("99"), 32);
        assert_eq!(race_count("7.9"), 7);
        assert_eq!(race_count("x"), 10);
    }

    #[test]
    fn macro_headers_replace_and_host_is_filled() {
        assert_eq!(
            with_header(
                ("GET /me HTTP/1.1\nAuthorization: old\n\n", false),
                "https://a.test",
                "Authorization",
                "Bearer t"
            )
            .unwrap(),
            "GET /me HTTP/1.1\nHost: a.test\nAuthorization: Bearer t\n\n"
        );
    }

    #[test]
    fn quitting_writes_a_save_that_is_started_but_not_written() {
        let folder = std::env::temp_dir()
            .join("penta-weft-repeater-quit")
            .join(std::process::id().to_string());
        let _ = std::fs::remove_dir_all(&folder);
        domain::init_workspace(&folder.join(".penta/workspace"), "lab", &[]).unwrap();
        let mut app = App::new(&folder, true);
        let host = app.host.clone().unwrap();
        app.repeater.load = Load::Loaded;
        // A send landed: its result was numbered and handed to a write that has not run yet
        // when the window closes.
        app.repeater.tabs[0].text = "GET /sent HTTP/1.1\nHost: a\n\n".to_string();
        let json = saved::serialize(&app.repeater.tabs, &[], Some("rep-1"));
        app.repeater.saved = Some(json.clone());
        app.repeater.save_generation = 1;
        flush_and_wait(&mut app);
        let stored = host.runtime().block_on(host.load_repeater_tabs()).unwrap();
        assert_eq!(stored.as_deref(), Some(json.as_str()));
        // Written: quitting again writes nothing more.
        assert!(start_save(&mut app, false).is_none());
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_received_message_opens_in_a_tab_aimed_at_its_origin() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut app = App::new(&dir, true);
        app.repeater.load = Load::Loaded;
        let msg = super::super::message::Message {
            method: "POST".into(),
            url: "https://shop.test:8443/cart?x=1".into(),
            host: "shop.test:8443".into(),
            request: "POST /cart?x=1 HTTP/1.1\nHost: shop.test:8443\n\nqty=2".into(),
            request_body: Some(b"qty=2".to_vec()),
            ..Default::default()
        };
        super::super::message::send(
            &mut app,
            &mut Act::default(),
            Pane::Repeater,
            &msg,
            super::super::message::Part::Request,
        );
        let tab = app.repeater.tab().unwrap();
        assert_eq!(tab.target, "https://shop.test:8443");
        assert_eq!(tab.text, msg.request);
        assert_eq!(
            tab.held.as_ref().map(|h| h.bytes.as_slice()),
            Some(&b"qty=2"[..])
        );
        assert_eq!(
            app.shell.tabs[app.shell.active].focus,
            Pane::Repeater.into()
        );

        // The first tab now holds a request: a second message opens a new tab.
        super::super::message::send(
            &mut app,
            &mut Act::default(),
            Pane::Repeater,
            &msg,
            super::super::message::Part::Request,
        );
        assert_eq!(app.repeater.tabs.len(), 2);
        assert_eq!(app.repeater.active, 1);
    }

    #[test]
    fn each_tab_sends_on_its_own_connection_slot_while_reuse_is_on() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut app = App::new(&dir, true);
        app.repeater.load = Load::Loaded;
        let first = app.repeater.tabs[0].id.clone();
        let own = |tab: &Tab| {
            send_settings(tab)
                .connection
                .is_some_and(|slot| Arc::ptr_eq(&slot, &tab.connection))
        };
        assert!(app.repeater.tabs[0].reuse_connection, "on by default");
        assert!(own(&app.repeater.tabs[0]));

        duplicate_tab(&mut app, &first);
        let (a, b) = (&app.repeater.tabs[0], &app.repeater.tabs[1]);
        assert!(b.reuse_connection && own(b));
        assert!(
            !Arc::ptr_eq(&a.connection, &b.connection),
            "a copy never shares the original's connection"
        );

        app.repeater.active = 0;
        toggle_reuse_connection(&mut app);
        assert!(!app.repeater.tabs[0].reuse_connection);
        assert!(send_settings(&app.repeater.tabs[0]).connection.is_none());
    }
}

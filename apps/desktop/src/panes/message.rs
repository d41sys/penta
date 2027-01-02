//! An HTTP message as the tools pass it to each other, and the one menu every message row
//! and body opens (Open Suite's message context menu, `HistoryContextMenu.java`).
//!
//! A caller builds a [`Message`] from what it holds and hands it with a [`MenuKind`] (what else
//! the caller supports) to [`menu`]. A row that has only the recorded exchange's summary passes
//! [`Message::from_record`]: the menu reads the exchange in full before it sends or copies it.
//!
//! The kit's menus do not scroll, so the menu keeps to about nine rows: the tools go under
//! Send to, the scans, PoCs, finds and browser views under Engagement tools, notes, tags and
//! Record an issue under Annotate, the copies under Copy, and the caller's entries with its
//! Delete, when there are more than [`EXTRA_FLAT`], under a submenu named by the message's
//! source. No submenu holds another.
//!
//! Find comments, Find scripts and Find references show what they find in a dialog
//! ([`State`], drawn by [`overlay`]) with Copy. Show as page draws the response in another
//! ([`page`]). Open response in browser and Request in
//! browser use the testing browser, which goes through the proxy: the response is served
//! sandboxed from `proxy::show`, never written to a file.

pub mod page;

use std::rc::Rc;
use std::sync::Arc;

use agent::ContextDocument;
use domain::store::TrafficAnnotationPatch;
use domain::{BlobStore, HeaderList, TrafficRecord, WorkspaceStore};
use proxy::codegen::{pastes_as_typed, printf_command, shell_escape, shell_line};
use proxy::linkfinder::{self, Script};
use proxy::{ReplayRequest, SnippetLang, decode_body_for_text, generate_request_snippet};
use weft::kit::{Dialog, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};

use policy::{ScopePolicy, ScopeRule, ScopeRuleKind};

use crate::App;
use crate::host::{Detail, record_url};
use crate::panes::agent::model::DocKind;
use crate::panes::agent::{attach, composer, side};
use crate::panes::match_replace::answer;
use crate::panes::organizer::OrganizerItemDetail;
use crate::panes::poc::PocTab;
use crate::panes::{
    Pane, comparer, decoder, findings, history, intruder, organizer, poc, repeater, scans,
    sequencer, settings,
};
use ui::theme;
use ui::{self, Tokens, grid, space, text as role};

/// Makes the request of a message again once its record is gone.
#[derive(Clone)]
pub struct Again(Arc<dyn Fn() -> Result<Message, String> + Send + Sync>);

impl Again {
    pub fn new(make: impl Fn() -> Result<Message, String> + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }
}

impl std::fmt::Debug for Again {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Again")
    }
}

impl PartialEq for Again {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// One recorded or held exchange, as much of it as the sender has.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Message {
    pub method: String,
    pub url: String,
    /// `host` or `host:port`, as scope rules name it.
    pub host: String,
    /// The raw request: head, blank line, body (lossy when the body is not text). Empty for a
    /// message made from a record's summary until it is read.
    pub request: String,
    /// The request body's bytes when the sender holds them.
    pub request_body: Option<Vec<u8>>,
    /// The raw response, when there is one.
    pub response: Option<String>,
    /// The recorded exchange this is, when it is one: Highlight and notes write its
    /// annotations, and an unread message is read from it.
    pub record: Option<i64>,
    /// How an unread message's request is had when its record is gone, if it can be.
    pub again: Option<Again>,
    /// It was made again, by tags that make another value each time: nobody sent it as it is.
    pub remade: bool,
    /// The tool the message comes from, as Organizer names it ("Proxy", "Repeater").
    pub source: String,
}

impl Message {
    /// A recorded exchange read in full (History's and Logger's detail).
    pub fn from_detail(d: &Detail, source: &str) -> Message {
        Message {
            method: d.record.method.clone(),
            url: d.url.clone(),
            host: d.record.host.clone(),
            request: d.request_text.clone(),
            request_body: Some(d.request_body.to_vec()),
            response: (!d.response_text.is_empty()).then(|| d.response_text.clone()),
            record: Some(d.record.id),
            again: None,
            remade: false,
            source: source.to_string(),
        }
    }

    /// A recorded exchange known by its summary row: the menu reads the rest when an item
    /// needs it.
    pub fn from_record(r: &TrafficRecord, source: &str) -> Message {
        Message {
            method: r.method.clone(),
            url: record_url(r),
            host: r.host.clone(),
            record: Some(r.id),
            source: source.to_string(),
            ..Message::default()
        }
    }

    /// A raw request for `url` (an Intercept hold, a Repeater tab): the method is the request
    /// line's, the host the URL's.
    pub fn from_raw(url: &str, request: String, response: Option<String>, source: &str) -> Message {
        Message {
            method: request
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string(),
            url: url.to_string(),
            host: url_host(url).to_string(),
            request,
            request_body: None,
            response,
            record: None,
            again: None,
            remade: false,
            source: source.to_string(),
        }
    }

    /// An Organizer item with its request and response read.
    pub fn from_organizer(d: &OrganizerItemDetail) -> Message {
        Message {
            method: d.item.method.clone(),
            url: d.item.url.clone(),
            host: url_host(&d.item.url).to_string(),
            request: d.request_raw.clone(),
            request_body: None,
            response: d.response_raw.clone(),
            record: d.item.source_traffic_id,
            again: None,
            remade: false,
            source: "Organizer".to_string(),
        }
    }

    /// Read: it has its request, or there is no record to read it from.
    fn is_read(&self) -> bool {
        !self.request.is_empty() || self.record.is_none()
    }

    /// The request's header lines.
    fn headers(&self) -> HeaderList {
        let mut out = HeaderList::new();
        let head = self
            .request
            .split("\r\n\r\n")
            .next()
            .and_then(|h| h.split("\n\n").next())
            .unwrap_or_default();
        for line in head.lines().skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                out.push(name.trim(), value.trim());
            }
        }
        out
    }

    /// The request body: the held bytes, else the text after the blank line.
    fn body(&self) -> Vec<u8> {
        if let Some(b) = &self.request_body {
            return b.clone();
        }
        self.request
            .split_once("\r\n\r\n")
            .or_else(|| self.request.split_once("\n\n"))
            .map(|(_, b)| b.as_bytes().to_vec())
            .unwrap_or_default()
    }
}

/// `host[:port]` of `scheme://host[:port]/path`.
fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, after)| after);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    authority.rsplit_once('@').map_or(authority, |(_, h)| h)
}

/// Which half of a message a tool that takes one text should load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Request,
    Response,
}

/// Load `msg` into the tool `to` and show it. Tools that take one text get `part`.
pub fn send(app: &mut App, act: &mut Act, to: Pane, msg: &Message, part: Part) {
    match to {
        Pane::Repeater => repeater::receive(app, act, msg),
        Pane::Intruder => intruder::receive(app, act, msg),
        Pane::Sequencer => sequencer::receive(app, act, msg),
        Pane::Organizer => organizer::receive(app, act, msg),
        Pane::Comparer => comparer::receive(app, act, msg, part),
        Pane::Decoder => decoder::receive(app, act, msg, part),
        Pane::Poc => poc::receive(app, act, msg),
        _ => {}
    }
}

type Press = Rc<dyn Fn(&mut App, &mut Act)>;
/// What Highlight does with the colour chosen ("" for none).
type Paint = Rc<dyn Fn(&mut App, &'static str)>;

/// What the caller supports beyond the items every message has (scope, Send to, Copy).
#[derive(Default)]
pub struct MenuKind {
    /// What a colour of Highlight writes, and the target's colour; `None`: no Highlight.
    highlight: Option<(Paint, String)>,
    note: Option<(String, Press)>,
    annotate: Vec<MenuOption<App>>,
    extra: Vec<MenuOption<App>>,
    delete: Option<(String, Press)>,
}

impl MenuKind {
    /// Highlight › the colours, written to the annotations of the exchanges `ids`; `current`
    /// is the target's colour ("" for none).
    pub fn highlight(self, ids: Vec<i64>, current: &str) -> Self {
        self.highlight_with(current, move |s: &mut App, color| {
            annotate_color(s, ids.clone(), color);
        })
    }

    /// Highlight › the colours, written by `paint` (an Organizer item's own highlight);
    /// `current` is the target's colour ("" for none).
    pub fn highlight_with(
        mut self,
        current: &str,
        paint: impl Fn(&mut App, &'static str) + 'static,
    ) -> Self {
        self.highlight = Some((Rc::new(paint), current.to_string()));
        self
    }

    /// The caller's note editor, first in Annotate: "Add note…" or "Edit note…".
    pub fn note(mut self, label: &str, press: impl Fn(&mut App, &mut Act) + 'static) -> Self {
        self.note = Some((label.to_string(), Rc::new(press)));
        self
    }

    /// The caller's other annotations (tags, a bookmark), in Annotate after the note.
    pub fn annotate(mut self, items: Vec<MenuOption<App>>) -> Self {
        self.annotate = items;
        self
    }

    /// The caller's own entries, last. With Delete, more than [`EXTRA_FLAT`] go in a submenu
    /// named by the message's source (the caller: "Intercept" › Forward, Drop…).
    pub fn extra(mut self, items: Vec<MenuOption<App>>) -> Self {
        self.extra = items;
        self
    }

    /// Delete item(s), when the caller can delete.
    pub fn delete(mut self, label: &str, press: impl Fn(&mut App, &mut Act) + 'static) -> Self {
        self.delete = Some((label.to_string(), Rc::new(press)));
        self
    }
}

/// The most of the caller's entries (Delete included) the menu shows at its top level; more
/// go in a submenu.
pub const EXTRA_FLAT: usize = 2;

/// The scope entry the menu shows: exactly one, by what the workspace policy decides for the
/// host and by whether the allow list alone puts it there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeItem {
    /// Out of scope, and adding the host to the allow list brings it in.
    Add,
    /// In scope through allow-list entries naming the host; taking them out takes it out.
    Remove,
    /// In scope through a wildcard entry or an include rule (named), which a Remove of the
    /// host's name would not undo.
    ByRule(String),
    /// Kept out by the deny list or an exclude rule (named), which an Add would not override.
    Excluded(String),
}

/// Whether `entry` of an allow list names `host` itself (`host` or `host:port`, case aside),
/// as opposed to covering it through a wildcard.
fn names_host(entry: &str, host: &str) -> bool {
    let bare = |h: &str| -> String {
        match h.rsplit_once(':') {
            Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => name.to_string(),
            _ => h.to_string(),
        }
    };
    entry.eq_ignore_ascii_case(host) || entry.eq_ignore_ascii_case(&bare(host))
}

/// `policy` with its allow list replaced by `allow` (deny list and rules kept).
fn with_allow(policy: &ScopePolicy, allow: Vec<String>) -> ScopePolicy {
    ScopePolicy::new(
        allow,
        policy.deny_hosts().to_vec(),
        policy.allow_loopback_lab(),
    )
    .with_rules(policy.rules().to_vec())
}

/// The allow entry or include rule of `policy` that puts `host` in scope.
fn covering(policy: &ScopePolicy, host: &str) -> String {
    let alone = |allow: Vec<String>, rules: Vec<ScopeRule>| {
        ScopePolicy::new(allow, Vec::new(), true)
            .with_rules(rules)
            .in_scope(host)
    };
    if let Some(entry) = policy
        .allow_hosts()
        .iter()
        .find(|e| alone(vec![(*e).clone()], Vec::new()))
    {
        return entry.clone();
    }
    policy
        .rules()
        .iter()
        .find(|r| r.spec().kind == ScopeRuleKind::Include && alone(Vec::new(), vec![(*r).clone()]))
        .map_or_else(|| A_RULE.to_string(), |r| r.spec().host.clone())
}

/// [`ScopeItem`]'s words for a rule it cannot name and for the deny list; the menu says them in
/// the window's language.
const A_RULE: &str = "a scope rule";
const DENY_LIST: &str = "the deny list";

/// What keeps `host` out of `policy` even with the host on the allow list.
fn excluding(policy: &ScopePolicy, host: &str) -> String {
    if policy.denies(host) {
        return DENY_LIST.to_string();
    }
    policy
        .rules()
        .iter()
        .find(|r| {
            r.spec().kind == ScopeRuleKind::Exclude
                && !ScopePolicy::new(vec![host.to_string()], Vec::new(), true)
                    .with_rules(vec![(*r).clone()])
                    .in_scope(host)
        })
        .map_or_else(|| A_RULE.to_string(), |r| format!("rule {}", r.spec().host))
}

/// The scope entry for `host` under the workspace's `policy` (`None` without a workspace, or
/// while the scope is being saved). The policy's own match decides, wildcards, include and
/// exclude rules and the deny list included.
pub fn scope_item(policy: Option<&ScopePolicy>, host: &str) -> Option<ScopeItem> {
    let policy = policy?;
    // A URL's host may hold `*` (`http://*.com/`), and as an allow entry that is a wildcard:
    // one press would put every host under it in scope. Such a host gets no scope entry.
    if host.is_empty() || host.contains('*') {
        return None;
    }
    let allow = policy.allow_hosts();
    Some(if policy.in_scope(host) {
        let rest = allow
            .iter()
            .filter(|e| !names_host(e, host))
            .cloned()
            .collect();
        let without = with_allow(policy, rest);
        if without.in_scope(host) {
            ScopeItem::ByRule(covering(&without, host))
        } else {
            ScopeItem::Remove
        }
    } else {
        let mut added = allow.to_vec();
        added.push(host.to_string());
        if with_allow(policy, added).in_scope(host) {
            ScopeItem::Add
        } else {
            ScopeItem::Excluded(excluding(policy, host))
        }
    })
}

/// The one scope entry for `host`, by [`scope_item`]: Add or Remove change the allow list;
/// a host in scope by a rule, or kept out by one, opens Settings › Scope where the rule lives.
/// `None` without a workspace, mid-save, or with no host.
pub fn scope_option(app: &App, host: &str) -> Option<MenuOption<App>> {
    let policy = app.host.as_ref()?.scope.try_lock().ok()?.clone();
    let item = scope_item(Some(&policy), host)?;
    let name = host.to_string();
    let option = match item {
        ScopeItem::Add => MenuOption::new(app.text("message.scope.add"))
            .on_press(move |s: &mut App, _| change_scope(s, name.clone(), true)),
        ScopeItem::Remove => MenuOption::new(app.text("message.scope.remove"))
            .on_press(move |s: &mut App, _| change_scope(s, name.clone(), false)),
        ScopeItem::ByRule(rule) => MenuOption::new(match rule.as_str() {
            A_RULE => app.text("message.scope.in_by_a_rule"),
            _ => app.format("message.scope.in_by", &[("rule", &rule)]),
        })
        .on_press(|s: &mut App, act| settings::open_section(s, act, settings::Section::Scope)),
        ScopeItem::Excluded(by) => MenuOption::new(match (by.as_str(), by.strip_prefix("rule ")) {
            (DENY_LIST, _) => app.text("message.scope.out_by_deny_list"),
            (_, Some(host)) => app.format("message.scope.out_by_rule", &[("host", &host)]),
            _ => app.text("message.scope.out_by_a_rule"),
        })
        .on_press(|s: &mut App, act| settings::open_section(s, act, settings::Section::Scope)),
    };
    Some(option.icon(Builtin::Target))
}

/// Add `name` to the allow list, or take every entry naming it out.
fn change_scope(app: &mut App, name: String, add: bool) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.scope_snapshot(), move |app, _, scope| {
        let mut allow = scope.allow_hosts().to_vec();
        if add {
            allow.push(name.clone());
        } else {
            allow.retain(|e| !names_host(e, &name));
        }
        let Some(host) = app.host.clone() else { return };
        let save = host.update_scope(
            allow,
            scope.deny_hosts().to_vec(),
            scope.allow_loopback_lab(),
        );
        app.spawn(save, move |app, _, result| match result {
            Ok(()) if add => {
                let said = app.format("message.scope.added", &[("host", &name)]);
                app.toast(Tone::Success, said);
            }
            Ok(()) => {
                let said = app.format("message.scope.removed", &[("host", &name)]);
                app.toast(Tone::Success, said);
            }
            Err(e) => {
                let said = app.format("message.scope.not_saved", &[("error", &e)]);
                app.toast(Tone::Danger, said);
            }
        });
    });
}

/// Run `then` with `msg` read in full, or why it cannot be: as it is, or read from its record
/// first. `part` is the half `then` needs: a request whose record is gone may be made again, a
/// response may not.
fn try_read(
    app: &mut App,
    act: &mut Act,
    msg: &Message,
    part: Part,
    then: impl FnOnce(&mut App, &mut Act, Result<&Message, String>) + Send + 'static,
) {
    let Some(id) = msg.record.filter(|_| !msg.is_read()) else {
        then(app, act, Ok(msg));
        return;
    };
    let Some(host) = app.host.clone() else { return };
    let source = msg.source.clone();
    let again = msg.again.clone().filter(|_| part == Part::Request);
    app.spawn(host.find_traffic_detail(id), move |app, act, result| {
        let read = match (result, again) {
            (Ok(Some(d)), _) => Ok(Message::from_detail(&d, &source)),
            (Ok(None), Some(again)) => (again.0)(),
            (Ok(None), None) => Err(app.format("message.gone", &[("id", &id)])),
            (Err(e), _) => Err(app.format("message.not_read", &[("id", &id), ("error", &e)])),
        };
        then(app, act, read.as_ref().map_err(Clone::clone));
    });
}

/// [`try_read`] that says in a toast why the message cannot be read.
fn with_read(
    app: &mut App,
    act: &mut Act,
    msg: &Message,
    part: Part,
    then: impl FnOnce(&mut App, &mut Act, &Message) + Send + 'static,
) {
    try_read(app, act, msg, part, move |app, act, read| match read {
        Ok(msg) => then(app, act, msg),
        Err(why) => app.toast(Tone::Danger, why),
    });
}

/// Read `msg` if it needs it, then load it into `to`.
pub fn send_read(app: &mut App, act: &mut Act, to: Pane, msg: &Message, part: Part) {
    with_read(app, act, msg, part, move |app, act, m| {
        send(app, act, to, m, part)
    });
}

/// Read `msg` if it needs it, then open a new finding on it.
pub fn record_issue(app: &mut App, act: &mut Act, msg: &Message) {
    with_read(app, act, msg, Part::Request, findings::record_issue);
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", shell_escape(value))
}

fn valid_method(m: &str) -> bool {
    let b = m.as_bytes();
    !b.is_empty()
        && b.len() <= 16
        && b[0].is_ascii_uppercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'-')
}

/// The request as a curl command (bash): its method, headers in order (not Host,
/// Content-Length or pseudo-headers), its exact body, and its URL.
pub fn curl(msg: &Message) -> String {
    let method = msg.method.trim().to_ascii_uppercase();
    let method = if valid_method(&method) {
        method
    } else {
        "GET".to_string()
    };
    let mut parts = vec![format!("curl --globoff -i -X {}", shell_quote(&method))];
    for (name, value) in msg.headers().iter() {
        let key = shell_line(name);
        let key = key.trim();
        if key.is_empty()
            || key.eq_ignore_ascii_case("host")
            || key.eq_ignore_ascii_case("content-length")
            || key.starts_with(':')
        {
            continue;
        }
        let clean = shell_line(value);
        let header = if clean.is_empty() {
            format!("{key};")
        } else {
            format!("{key}: {clean}")
        };
        parts.push(format!("  -H {}", shell_quote(&header)));
    }
    let body = msg.body();
    if !body.is_empty() {
        // A body that is not text, or that a terminal would act on when pasted, is written by
        // printf from octal escapes.
        match std::str::from_utf8(&body)
            .ok()
            .filter(|t| pastes_as_typed(t))
        {
            Some(text) => parts.push(format!("  --data-raw {}", shell_quote(text))),
            None => {
                parts[0] = format!("{} | {}", printf_command(&body), parts[0]);
                parts.push("  --data-binary @-".to_string());
            }
        }
    }
    parts.push(format!("  -- {}", shell_quote(shell_line(&msg.url).trim())));
    parts.join(" \\\n")
}

/// The code formats of Copy as code.
const LANGS: [(SnippetLang, &str); 4] = [
    (SnippetLang::PythonRequests, "Python"),
    (SnippetLang::JsFetch, "JavaScript"),
    (SnippetLang::GoNetHttp, "Go"),
    (SnippetLang::Httpie, "HTTPie"),
];

/// The request in `lang`, auth headers redacted.
fn code(msg: &Message, lang: SnippetLang) -> String {
    // The URL names the host; a Host line the message's head carries is not the request's own.
    let mut headers = HeaderList::new();
    for (name, value) in msg.headers().iter() {
        if !name.eq_ignore_ascii_case("host") {
            headers.push(name, value);
        }
    }
    let req = ReplayRequest {
        method: msg.method.clone(),
        url: msg.url.clone(),
        headers,
        body: msg.body(),
    };
    generate_request_snippet(&req, lang, true)
}

/// Write `color` to the annotations of exchanges `ids`; History and Logger re-read them.
fn annotate_color(app: &mut App, ids: Vec<i64>, color: &'static str) {
    let Some(host) = app.host.clone() else { return };
    let what = ids.clone();
    let patch = TrafficAnnotationPatch {
        color: Some(color.to_string()),
        ..TrafficAnnotationPatch::default()
    };
    app.spawn(
        host.patch_annotations(ids, patch),
        move |app, _, result| match result {
            Ok(()) => {
                history::annotated(app, &what);
            }
            Err(e) => {
                let said = app.format("message.highlight_not_saved", &[("error", &e)]);
                app.toast(Tone::Danger, said);
            }
        },
    );
}

/// A Send to item: it reads the message if it needs it, then loads it into `to`.
fn send_item(label: &str, msg: &Rc<Message>, to: Pane, part: Part) -> MenuOption<App> {
    let msg = Rc::clone(msg);
    MenuOption::new(label).on_press(move |s: &mut App, act| send_read(s, act, to, &msg, part))
}

/// The shortcuts the message grids bind (History, Logger), as menus show them.
pub const TO_REPEATER: &str = "⌘R";
pub const TO_INTRUDER: &str = "⌘I";
pub const TO_ORGANIZER: &str = "⌘O";

/// The tool a message grid's key sends the chosen message to: ⌘R, ⌘I, ⌘O.
pub fn send_key(ev: &weft::KeyEvent) -> Option<Pane> {
    let m = ev.mods;
    if !m.cmd || m.shift || m.alt || m.ctrl {
        return None;
    }
    match ev.key.as_str() {
        "r" | "R" => Some(Pane::Repeater),
        "i" | "I" => Some(Pane::Intruder),
        "o" | "O" => Some(Pane::Organizer),
        _ => None,
    }
}

/// Characters of the URL the menu's heading shows before it is cut.
const HEADING_CHARS: usize = 64;

/// The menu's heading: the URL, cut with an ellipsis when long.
fn heading(url: &str) -> String {
    match url.char_indices().nth(HEADING_CHARS) {
        Some((at, _)) => format!("{}…", &url[..at]),
        None => url.to_string(),
    }
}

/// The message menu, in Open Suite's order and short enough to open in half of a 600 px
/// window (the kit's menus do not scroll): the URL, scope (one item), Send to › the tools,
/// Engagement tools › the scans, the PoCs, the finds and the browser views, Annotate › the
/// note, the caller's annotations and Record an issue, Highlight › the colours, Copy › the
/// URL, curl, code and the response's links, then the caller's entries and Delete (a submenu
/// named by the message's source when more than [`EXTRA_FLAT`]). No submenu holds another.
pub fn menu(app: &App, _cx: &Cx, msg: &Message, kind: MenuKind) -> Vec<MenuOption<App>> {
    let msg = Rc::new(msg.clone());
    let mut items = vec![MenuOption::heading(heading(&msg.url))];
    if let Some(scope) = scope_option(app, &msg.host) {
        items.push(MenuOption::separator());
        items.push(scope);
    }
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new(app.text("message.send_to"))
            .icon(Builtin::Send)
            .submenu(send_to(app, &msg)),
    );
    items.push(MenuOption::new(app.text("message.engagement")).submenu(engagement(app, &msg)));
    items.push(agent_item(app, &msg));
    let MenuKind {
        highlight,
        note,
        annotate,
        extra,
        delete,
    } = kind;
    let mut notes: Vec<MenuOption<App>> = note
        .map(|(label, press)| {
            MenuOption::new(label).on_press(move |s: &mut App, act| press(s, act))
        })
        .into_iter()
        .collect();
    notes.extend(annotate);
    if !notes.is_empty() {
        notes.push(MenuOption::separator());
    }
    let for_issue = Rc::clone(&msg);
    notes.push(
        MenuOption::new(app.text("message.record_issue"))
            .on_press(move |s: &mut App, act| record_issue(s, act, &for_issue)),
    );
    items.push(MenuOption::separator());
    items.push(MenuOption::new(app.text("message.annotate")).submenu(notes));
    if let Some((paint, current)) = highlight {
        items.push(
            MenuOption::new(app.text("message.highlight")).submenu(colors(app, paint, &current)),
        );
    }
    items.push(
        MenuOption::new(app.text("ui.copy"))
            .icon(Builtin::Copy)
            .submenu(copies(app, &msg)),
    );
    let entries = extra.len() + usize::from(delete.is_some());
    let mut own = extra;
    if let Some((label, press)) = delete {
        if !own.is_empty() {
            own.push(MenuOption::separator());
        }
        own.push(
            MenuOption::new(label)
                .icon(Builtin::Trash)
                .danger(true)
                .on_press(move |s: &mut App, act| press(s, act)),
        );
    }
    if !own.is_empty() {
        items.push(MenuOption::separator());
        if entries > EXTRA_FLAT {
            items.push(MenuOption::new(msg.source.clone()).submenu(own));
        } else {
            items.extend(own);
        }
    }
    items
}

/// Agent › Ask, Explain, Prove, over the recorded exchange, read as the chat's request
/// documents are (credentials left out); only once it is read does anything follow. Ask and
/// Prove attach it to the chat and send nothing; Explain hands it to a side question. A message
/// that is not in History cannot be handed over, and the item says so.
fn agent_item(app: &App, msg: &Message) -> MenuOption<App> {
    let item = MenuOption::new(app.text("pane.agent"));
    let Some(id) = msg.record.filter(|&id| id > 0) else {
        return item
            .disabled(true)
            .hint(app.text(if msg.source == "Repeater" {
                "message.agent.send_first"
            } else {
                "message.agent.not_recorded"
            }));
    };
    item.submenu(
        [
            ("message.agent.ask", Agent::Ask),
            ("message.agent.explain", Agent::Explain),
            ("message.agent.prove", Agent::Prove),
        ]
        .map(|(key, what)| {
            MenuOption::new(app.text(key)).on_press(move |s: &mut App, _| ask_agent(s, id, what))
        })
        .into(),
    )
}

#[derive(Clone, Copy)]
pub(crate) enum Agent {
    /// The request attached and the words field ready.
    Ask,
    /// The request attached and asked about beside the chat.
    Explain,
    /// The request attached and the instruction typed, for the person to send.
    Prove,
}

pub(crate) fn ask_agent(app: &mut App, id: i64, what: Agent) {
    let source = format!("request:{id}");
    match what {
        Agent::Ask => attach::attach_then(app, DocKind::Request, source, |app, act, _| {
            app.open_pane(act, Pane::Agent);
            act.focus("agent-prompt:area");
        }),
        // A side question carries the request itself: the chat's next message does not.
        Agent::Explain => attach::read_then(app, DocKind::Request, source, move |app, act, doc| {
            app.open_pane(act, Pane::Agent);
            let question = app.text("message.agent.explain_question");
            let attachment = side::Attachment {
                label: doc.label.clone(),
                document: ContextDocument {
                    name: doc.label,
                    history_id: Some(id),
                    text: doc.text,
                },
            };
            if side::open_and_ask(app, question, Some(attachment)) {
                act.focus("agent-side-input:area");
            }
        }),
        Agent::Prove => attach::attach_then(app, DocKind::Request, source, move |app, act, _| {
            app.open_pane(act, Pane::Agent);
            // The instruction names the request; what was captured stays in the document.
            let words = app.format("message.agent.prove_prompt", &[("id", &id)]);
            let typed = app.agent.autonomous.prompt_text.trim_end();
            let words = if typed.is_empty() {
                words
            } else {
                format!("{typed}\n\n{words}")
            };
            composer::fill(app, words);
            act.focus("agent-prompt:area");
        }),
    }
}

/// Engagement tools › a passive scan (the passive rules over the response, nothing sent) and
/// an active scan (the audit checks against the request), each a task in Scans; the test of an
/// AI feature, set up in Scans; the CSRF and clickjacking PoCs; Find references, comments and
/// scripts; then the response as a picture of its page, and the response and the request in the
/// testing browser.
fn engagement(app: &App, msg: &Rc<Message>) -> Vec<MenuOption<App>> {
    let has_response = msg.response.is_some() || !msg.is_read();
    let scan = |key: &str, active: bool| {
        let msg = Rc::clone(msg);
        MenuOption::new(app.text(key)).on_press(move |s: &mut App, act| {
            // A scan reads the record itself; only a request that can be made again is read here.
            if active && msg.again.is_some() {
                with_read(s, act, &msg, Part::Request, |s, act, m| {
                    scans::scan_message(s, act, m, true)
                });
            } else {
                scans::scan_message(s, act, &msg, active);
            }
        })
    };
    let poc_item = |key: &str, tab: PocTab| {
        let msg = Rc::clone(msg);
        MenuOption::new(app.text(key)).on_press(move |s: &mut App, act| {
            with_read(s, act, &msg, Part::Request, move |s, act, m| {
                poc::receive_on(s, act, m, tab)
            });
        })
    };
    let find = |key: &str, what: Find| {
        let msg = Rc::clone(msg);
        MenuOption::new(app.text(key))
            .disabled(what != Find::References && !has_response)
            .on_press(move |s: &mut App, act| find_in(s, act, &msg, what))
    };
    let for_show = Rc::clone(msg);
    let for_ai = Rc::clone(msg);
    let for_page = Rc::clone(msg);
    let for_answer = Rc::clone(msg);
    let url = msg.url.clone();
    let method = msg.method.clone();
    vec![
        scan("message.passive_scan", false),
        scan("message.active_scan", true),
        MenuOption::new(app.text("message.ai_app"))
            .on_press(move |s: &mut App, act| scans::test_as_ai_app(s, act, &for_ai)),
        MenuOption::separator(),
        poc_item("message.csrf_poc", PocTab::Csrf),
        poc_item("message.clickjack_poc", PocTab::Clickjack),
        MenuOption::separator(),
        find("message.find.references", Find::References),
        find("message.find.comments", Find::Comments),
        find("message.find.scripts", Find::Scripts),
        MenuOption::separator(),
        MenuOption::new(app.text("message.show_page"))
            .disabled(!page::may_show(msg))
            .on_press(move |s: &mut App, act| {
                with_read(s, act, &for_page, Part::Response, |s, _, m| {
                    page::open(s, m)
                });
            }),
        MenuOption::new(app.text("message.answer_with"))
            .disabled(!has_response)
            .on_press(move |s: &mut App, _| answer::from_message(s, &for_answer)),
        MenuOption::new(app.text("message.open_response"))
            .disabled(!has_response)
            .on_press(move |s: &mut App, act| {
                with_read(s, act, &for_show, Part::Response, |s, _, m| {
                    show_response(s, m)
                });
            }),
        MenuOption::new(app.text("message.request_in_browser"))
            .on_press(move |s: &mut App, _| request_in_browser(s, &method, &url)),
    ]
}

/// Send to › Repeater, Intruder, Sequencer, Comparer (the request, and the response when there
/// is one), Decoder, Organizer.
fn send_to(app: &App, msg: &Rc<Message>) -> Vec<MenuOption<App>> {
    let mut items = vec![
        send_item("Repeater", msg, Pane::Repeater, Part::Request).hint(TO_REPEATER),
        send_item("Intruder", msg, Pane::Intruder, Part::Request).hint(TO_INTRUDER),
        send_item("Sequencer", msg, Pane::Sequencer, Part::Request),
        send_item(
            &app.text("message.comparer_request"),
            msg,
            Pane::Comparer,
            Part::Request,
        ),
    ];
    if msg.response.is_some() || !msg.is_read() {
        items.push(send_item(
            &app.text("message.comparer_response"),
            msg,
            Pane::Comparer,
            Part::Response,
        ));
    }
    items.push(send_item("Decoder", msg, Pane::Decoder, Part::Request));
    if msg.source != "Organizer" {
        items.push(send_item("Organizer", msg, Pane::Organizer, Part::Request).hint(TO_ORGANIZER));
    }
    items
}

/// The catalog key of a [`theme::HIGHLIGHTS`] name.
pub(crate) fn highlight_key(name: &str) -> &'static str {
    match name {
        "red" => "message.colour.red",
        "orange" => "message.colour.orange",
        "yellow" => "message.colour.yellow",
        "green" => "message.colour.green",
        "cyan" => "message.colour.cyan",
        "blue" => "message.colour.blue",
        "magenta" => "message.colour.magenta",
        _ => "message.colour.gray",
    }
}

/// Highlight › the colours, the current one checked, then None.
fn colors(app: &App, paint: Paint, current: &str) -> Vec<MenuOption<App>> {
    let mut items: Vec<MenuOption<App>> = theme::HIGHLIGHTS
        .into_iter()
        .map(|name| {
            let paint = Rc::clone(&paint);
            MenuOption::new(app.text(highlight_key(name)))
                .checked(current == name)
                .on_press(move |s: &mut App, _| paint(s, name))
        })
        .collect();
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new(app.text("ui.none"))
            .disabled(current.is_empty())
            .on_press(move |s: &mut App, _| paint(s, "")),
    );
    items
}

/// Copy › the URL, a curl command, code in each language (auth headers redacted), then the
/// links the response holds.
fn copies(app: &App, msg: &Rc<Message>) -> Vec<MenuOption<App>> {
    let for_curl = Rc::clone(msg);
    let url = msg.url.clone();
    let mut items = vec![
        MenuOption::new("URL").on_press(move |s: &mut App, act| {
            act.copy(url.clone());
            let said = s.text("message.url_copied");
            s.toast(Tone::Neutral, said);
        }),
        MenuOption::new(app.text("message.curl_command")).on_press(move |s: &mut App, act| {
            with_read(s, act, &for_curl, Part::Request, |s, act, m| {
                act.copy(curl(m));
                let said = s.text("message.curl_copied");
                s.toast(Tone::Neutral, said);
            });
        }),
    ];
    items.extend(LANGS.iter().map(|&(lang, name)| {
        let msg = Rc::clone(msg);
        MenuOption::new(name).on_press(move |s: &mut App, act| {
            with_read(s, act, &msg, Part::Request, move |s, act, m| {
                act.copy(code(m, lang));
                let said = s.format("message.copied_as", &[("name", &name)]);
                s.toast(Tone::Neutral, said);
            });
        })
    }));
    let for_links = Rc::clone(msg);
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new(app.text("message.links"))
            .disabled(msg.response.is_none() && msg.is_read())
            .on_press(move |s: &mut App, act| {
                with_read(s, act, &for_links, Part::Response, |s, act, m| {
                    let links = linkfinder::links(response_body(m), &m.url);
                    if links.is_empty() {
                        let said = s.text("message.no_links");
                        s.toast(Tone::Neutral, said);
                    } else {
                        act.copy(links.join("\n"));
                        let n = links.len();
                        let said = s.plural("message.links_copied", n as f64, &[("count", &n)]);
                        s.toast(Tone::Neutral, said);
                    }
                });
            }),
    );
    items
}

// ---- Engagement tools ------------------------------------------------------------------

/// The response's body: after its blank line ("" with no response).
fn response_body(msg: &Message) -> &str {
    let resp = msg.response.as_deref().unwrap_or_default();
    resp.split_once("\r\n\r\n")
        .or_else(|| resp.split_once("\n\n"))
        .map_or("", |(_, b)| b)
}

/// Whether the response is a script (its comments are read as script throughout).
fn response_is_script(msg: &Message) -> bool {
    let resp = msg.response.as_deref().unwrap_or_default();
    let head = resp.split("\r\n\r\n").next().unwrap_or_default();
    head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(n, v)| {
            let v = v.to_ascii_lowercase();
            n.trim().eq_ignore_ascii_case("content-type")
                && (v.contains("javascript") || v.contains("ecmascript"))
        })
    })
}

/// What the results dialog looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Find {
    References,
    Comments,
    Scripts,
}

impl Find {
    const fn title_key(self) -> &'static str {
        match self {
            Find::References => "message.find.references_title",
            Find::Comments => "message.find.comments_title",
            Find::Scripts => "message.find.scripts_title",
        }
    }

    const fn column_keys(self) -> [&'static str; 2] {
        match self {
            Find::References => ["message.find.request", "message.find.url"],
            Find::Comments => ["ui.kind", "message.find.comment"],
            Find::Scripts => ["ui.kind", "message.find.script"],
        }
    }

    const fn none_key(self) -> &'static str {
        match self {
            Find::References => "message.find.no_references",
            Find::Comments => "message.find.no_comments",
            Find::Scripts => "message.find.no_scripts",
        }
    }
}

/// The results dialog's rows, or where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Load {
    Loading,
    Failed(String),
    Ready(Vec<[String; 2]>),
}

/// The open results dialog: what it finds, in which message, and what it found.
#[derive(Clone, Debug)]
pub struct Results {
    find: Find,
    msg: Message,
    load: Load,
    /// Which find this is: an answer for an earlier one is dropped.
    request: u64,
}

/// The message menu's own state: its dialogs.
#[derive(Debug, Default)]
pub struct State {
    pub(crate) results: Option<Results>,
    pub(crate) page: Option<page::PageView>,
    /// The last find or drawing started; each new one takes the next number.
    requests: u64,
}

/// The comments or scripts of `msg`'s response, as the dialog's rows.
fn found_in(msg: &Message, find: Find) -> Vec<[String; 2]> {
    let body = response_body(msg);
    match find {
        Find::Comments => linkfinder::comments(body, response_is_script(msg))
            .into_iter()
            .map(|c| [c.kind.label().to_string(), c.text])
            .collect(),
        Find::Scripts => linkfinder::scripts(body, &msg.url)
            .into_iter()
            .map(|s| match s {
                Script::External(url) => ["External".to_string(), url],
                Script::Inline(code) => ["Inline".to_string(), code],
            })
            .collect(),
        Find::References => Vec::new(),
    }
}

/// The recorded pages whose responses link to `url`: the History search for its path names
/// the candidates, and each candidate's body is read to be sure.
fn references_to(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    url: &str,
) -> Result<Vec<[String; 2]>, String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let path_at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let path = rest[path_at..].split(['?', '#']).next().unwrap_or_default();
    let needle = if path.len() > 1 {
        path
    } else {
        &rest[..path_at]
    };
    let hits = store
        .search_traffic_fts(needle, linkfinder::MAX_RESULTS)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for hit in hits {
        let rec = hit.record;
        let Some(bytes) = rec
            .response_blob_hash
            .as_deref()
            .and_then(|h| blobs.get(h).ok())
        else {
            continue;
        };
        let headers = HeaderList::from_json(&rec.response_headers_json).unwrap_or_default();
        let text = decode_body_for_text(headers.get_joined("content-encoding").as_deref(), &bytes);
        let page = record_url(&rec);
        if linkfinder::references(&text, &page, url) {
            out.push([
                format!("#{} {} {}", rec.id, rec.method, rec.status_code),
                page,
            ]);
        }
    }
    Ok(out)
}

/// Open the results dialog for `what` in `msg` and fill it.
fn find_in(app: &mut App, act: &mut Act, msg: &Message, what: Find) {
    app.message.requests += 1;
    let request = app.message.requests;
    app.message.results = Some(Results {
        find: what,
        msg: msg.clone(),
        load: Load::Loading,
        request,
    });
    if what == Find::References {
        let Some(host) = app.host.clone() else {
            app.message.results = None;
            return;
        };
        let (store, blobs) = (host.store.clone(), host.blobs.clone());
        let url = msg.url.clone();
        app.spawn(
            async move {
                tokio::task::spawn_blocking(move || references_to(&store, &blobs, &url))
                    .await
                    .map_err(|e| e.to_string())?
            },
            move |app, _, result| fill(&mut app.message, request, result),
        );
        return;
    }
    try_read(app, act, msg, Part::Response, move |app, _, read| {
        let rows = read.map(|m| {
            if let Some(r) = app
                .message
                .results
                .as_mut()
                .filter(|r| r.request == request)
            {
                r.msg = m.clone();
            }
            found_in(m, what)
        });
        fill(&mut app.message, request, rows);
    });
}

/// Put find `request`'s answer in the dialog, unless a later find (or closing) replaced it.
fn fill(state: &mut State, request: u64, result: Result<Vec<[String; 2]>, String>) {
    if let Some(r) = state.results.as_mut().filter(|r| r.request == request) {
        r.load = match result {
            Ok(rows) => Load::Ready(rows),
            Err(e) => Load::Failed(e),
        };
    }
}

/// Open response in browser: stage the response as it was received and open the one-time
/// link in the testing browser. A recorded exchange is staged from its stored bytes (decoded
/// of any content encoding), so pictures and other binary bodies show as they were; a message
/// held only as text is staged only when its content type is text.
fn show_response(app: &mut App, msg: &Message) {
    let Some(host) = app.host.clone() else { return };
    let url = msg.url.clone();
    if let Some(id) = msg.record {
        let (store, blobs) = (host.store.clone(), host.blobs.clone());
        app.spawn(
            async move {
                tokio::task::spawn_blocking(move || stage_record(&store, &blobs, id, &url))
                    .await
                    .map_err(|e| NotStaged::Other(e.to_string()))?
            },
            |app, _, staged| open_staged(app, staged),
        );
        return;
    }
    let Some(resp) = msg.response.as_deref() else {
        let said = app.text("message.no_response");
        app.toast(Tone::Neutral, said);
        return;
    };
    let (head, body) = proxy::show::split(resp);
    let staged = if is_text_type(&header_value(head, "content-type").unwrap_or_default()) {
        proxy::show::stage(head, body, Some(&url)).map_err(|e| NotStaged::Other(e.to_string()))
    } else {
        Err(NotStaged::TextOnly)
    };
    open_staged(app, staged);
}

/// Why a response was not staged for the browser.
#[derive(Debug)]
pub(crate) enum NotStaged {
    TextOnly,
    Gone(i64),
    NoBody,
    Encoding(String, String),
    Other(String),
}

fn open_staged(app: &mut App, staged: Result<String, NotStaged>) {
    let Some(host) = app.host.clone() else { return };
    let error = match staged {
        Ok(link) => {
            app.launch_browser(host.open_testing_browser_url(link), |app, result| {
                if let Err(e) = result {
                    browser_not_opened(app, &e.to_string());
                }
            });
            return;
        }
        Err(e) => not_staged_words(&e),
    };
    let said = app.format("message.not_opened", &[("error", &error)]);
    app.toast(Tone::Danger, said);
}

pub(crate) fn not_staged_words(error: &NotStaged) -> String {
    match error {
        NotStaged::TextOnly => crate::i18n::text("message.text_only"),
        NotStaged::Gone(id) => crate::i18n::format("message.exchange_gone", &[("id", id)]),
        NotStaged::NoBody => crate::i18n::text("message.no_body"),
        NotStaged::Encoding(encoding, e) => crate::i18n::format(
            "message.not_decoded",
            &[("encoding", encoding), ("error", e)],
        ),
        NotStaged::Other(e) => e.clone(),
    }
}

fn browser_not_opened(app: &mut App, error: &str) {
    let said = app.format("message.browser_not_opened", &[("error", &error)]);
    app.toast(Tone::Danger, said);
}

/// Exchange `id` and its response's body from the stored bytes, not compressed.
fn stored_response(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    id: i64,
) -> Result<(TrafficRecord, Vec<u8>), NotStaged> {
    let other = |e: String| NotStaged::Other(e);
    let record = store
        .get_traffic_by_id(id)
        .map_err(|e| other(e.to_string()))?
        .ok_or(NotStaged::Gone(id))?;
    let hash = record
        .response_blob_hash
        .as_deref()
        .ok_or(NotStaged::NoBody)?;
    let raw = blobs.get(hash).map_err(|e| other(e.to_string()))?;
    let headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
    let body = match headers.get_joined("content-encoding") {
        Some(enc) => {
            proxy::encoding::decode_http_body(Some(&enc), &raw, proxy::show::MAX_BYTES)
                .map_err(|e| NotStaged::Encoding(enc.to_string(), e.to_string()))?
                .bytes
        }
        None => raw,
    };
    Ok((record, body))
}

/// A response as it was received, its body not compressed.
pub(crate) struct RecordedAnswer {
    pub code: u16,
    pub headers: HeaderList,
    pub body: Vec<u8>,
    /// The body is not all of what the server sent.
    pub cut: bool,
}

/// The response of `msg`, from its stored bytes when it is a recorded exchange. One without a
/// body has an empty one.
pub(crate) fn recorded_answer(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    msg: &Message,
) -> Result<RecordedAnswer, NotStaged> {
    let Some(id) = msg.record else {
        let (head, body) = proxy::show::split(msg.response.as_deref().unwrap_or_default());
        let kind = header_value(head, "content-type").unwrap_or_default();
        if !body.is_empty() && !is_text_type(&kind) {
            return Err(NotStaged::TextOnly);
        }
        let code = head.split_whitespace().nth(1).and_then(|c| c.parse().ok());
        return Ok(RecordedAnswer {
            code: code.ok_or(NotStaged::NoBody)?,
            headers: page::headers_of(head),
            body: body.to_vec(),
            cut: false,
        });
    };
    let (record, body) = match stored_response(store, blobs, id) {
        Err(NotStaged::NoBody) => {
            let record = store
                .get_traffic_by_id(id)
                .map_err(|e| NotStaged::Other(e.to_string()))?
                .filter(|record| record.status_code != 0)
                .ok_or(NotStaged::NoBody)?;
            (record, Vec::new())
        }
        read => read?,
    };
    Ok(RecordedAnswer {
        code: record.status_code,
        headers: HeaderList::from_json(&record.response_headers_json).unwrap_or_default(),
        // A row without its body says why.
        cut: record.response_body_cut() || (body.is_empty() && !record.state_reason.is_empty()),
        body,
    })
}

/// Stage exchange `id`'s response from its stored bytes.
fn stage_record(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    id: i64,
    url: &str,
) -> Result<String, NotStaged> {
    let (record, body) = stored_response(store, blobs, id)?;
    let headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
    let content_type = headers.get_joined("content-type").unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {content_type}",
        record.status_code
    );
    proxy::show::stage(&head, &body, Some(url)).map_err(|e| NotStaged::Other(e.to_string()))
}

/// The value of header `name` in a response head (status line, then header lines).
fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(n, _)| n.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string())
}

/// Whether a body of `content_type` survives being held as text: text, JSON, XML, JavaScript
/// and SVG, and a response with no content type (served as plain text).
fn is_text_type(content_type: &str) -> bool {
    let t = content_type.to_ascii_lowercase();
    let t = t.split(';').next().unwrap_or_default().trim();
    t.is_empty()
        || t.starts_with("text/")
        || t.ends_with("+json")
        || t.ends_with("+xml")
        || matches!(
            t,
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "image/svg+xml"
        )
}

/// Whether `url` may be handed to the browser: an absolute `http` or `https` URL (anything
/// else, a leading `-` above all, could be read as a browser flag or a local file).
fn is_web_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && url.len() > "https://".len()
        && !url.chars().any(char::is_control)
}

/// Open the request's URL in the testing browser. Only a GET can be made by opening a URL;
/// for another method the toast points to the CSRF PoC, which makes it from a page.
fn request_in_browser(app: &mut App, method: &str, url: &str) {
    if !is_web_url(url) {
        let said = app.text("message.only_web_url");
        app.toast(Tone::Neutral, said);
        return;
    }
    if !method.eq_ignore_ascii_case("GET") {
        let said = app.format("message.only_get", &[("method", &method)]);
        app.toast(Tone::Neutral, said);
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.launch_browser(
        host.open_testing_browser_url(url.to_string()),
        |app, result| {
            if let Err(e) = result {
                browser_not_opened(app, &e.to_string());
            }
        },
    );
}

/// The results dialog's list height: about ten rows.
const RESULTS_H: f32 = 240.0;
const RESULTS_W: f32 = 640.0;

/// The open dialogs of the menu.
pub fn overlay(app: &App, cx: &Cx) -> Vec<El<App>> {
    results(app, cx)
        .into_iter()
        .chain(page::dialog(app, cx))
        .collect()
}

/// The results dialog, when it is open.
fn results(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(r) = &app.message.results else {
        return Vec::new();
    };
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let cols_titles = r.find.column_keys();
    let cols = [
        grid::Col::text(cx.text(cols_titles[0]), 140.0),
        grid::Col::fill(cx.text(cols_titles[1]), 240.0),
    ];
    let table = grid::Table::new(&ink, &cols);
    let what = r.find;
    let retry_msg = r.msg.clone();
    let region: El<App> = match &r.load {
        Load::Loading => ui::loading_state(
            cx,
            "message-results-loading",
            cx.text("message.find.looking"),
        ),
        Load::Failed(e) => ui::error_state(cx, "message-results-error", e, move |s, act| {
            find_in(s, act, &retry_msg, what);
        }),
        Load::Ready(rows) if rows.is_empty() => ui::empty_state(
            cx,
            "message-results-empty",
            cx.text(what.none_key()),
            Some(cx.text(match what {
                Find::References => "message.find.history_only",
                _ => "message.find.from_body",
            })),
            None,
        ),
        Load::Ready(rows) => {
            let lines = rows
                .iter()
                .map(|[a, b]| {
                    table.row(
                        false,
                        [
                            Some(grid::words(
                                &ink,
                                match a.as_str() {
                                    "External" => cx.text("message.find.external").to_string(),
                                    "Inline" => cx.text("message.find.inline").to_string(),
                                    _ => a.clone(),
                                },
                                t.colors.text_muted,
                            )),
                            Some(grid::mono(
                                &ink,
                                role::sanitize_display(b),
                                t.colors.text_body,
                            )),
                        ],
                    )
                })
                .collect();
            table.list(
                cx,
                "message-results-table",
                "message-results-scroll",
                lines,
                None,
            )
        }
    };
    let copy = match &r.load {
        Load::Ready(rows) if !rows.is_empty() => {
            let text = rows
                .iter()
                .map(|[a, b]| format!("{a}\t{b}"))
                .collect::<Vec<_>>()
                .join("\n");
            let n = rows.len();
            Some(
                ui::button(
                    cx,
                    "message-results-copy",
                    cx.text("ui.copy"),
                    ui::Kind::Quiet,
                )
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act| {
                    act.copy(text.clone());
                    let said = s.plural("message.rows_copied", n as f64, &[("count", &n)]);
                    s.toast(Tone::Neutral, said);
                })
                .build(cx),
            )
        }
        _ => None,
    };
    let count = match &r.load {
        Load::Ready(rows) => cx.format(
            "message.find.found",
            &[("n", &rows.len()), ("url", &heading(&r.msg.url))],
        ),
        _ => heading(&r.msg.url),
    };
    let body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            role::caption(t, count)
                .color(t.colors.text_muted)
                .max_lines(2),
        )
        .child(col().w_full().h(RESULTS_H).min_h(0.0).child(region))
        .child(ui::dialog_footer(cx, copy.into_iter().collect()))
        .pad_xy(0.0, space::XS);
    Dialog::new("message-results", cx.text(what.title_key()))
        .size(RESULTS_W)
        .close_label(cx.text("ui.close"))
        .child(body)
        .on_dismiss(|s: &mut App, _| s.message.results = None)
        .build(cx)
        .into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_for_an_earlier_find_is_dropped() {
        let msg = Message::from_raw(
            "https://a.test/",
            "GET / HTTP/1.1\r\n\r\n".into(),
            None,
            "Test",
        );
        let mut state = State {
            results: Some(Results {
                find: Find::References,
                msg,
                load: Load::Loading,
                request: 2,
            }),
            page: None,
            requests: 2,
        };
        fill(&mut state, 1, Ok(vec![["old".into(), "row".into()]]));
        assert!(matches!(
            state.results.as_ref().map(|r| &r.load),
            Some(Load::Loading)
        ));
        fill(&mut state, 2, Ok(vec![["new".into(), "row".into()]]));
        assert!(matches!(
            state.results.as_ref().map(|r| &r.load),
            Some(Load::Ready(rows)) if rows[0][0] == "new"
        ));
    }

    #[test]
    fn only_a_web_url_goes_to_the_browser() {
        for ok in ["https://shop.test/a?b=1", "HTTP://shop.test/"] {
            assert!(is_web_url(ok), "{ok}");
        }
        for bad in [
            "--remote-debugging-port=9222",
            "-x https://shop.test/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "shop.test/a",
            "https://",
            "https://shop.test/\n--flag",
        ] {
            assert!(!is_web_url(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_text_held_response_is_staged_only_when_its_type_is_text() {
        let head = "HTTP/1.1 200 OK\r\nX-A: 1\r\ncontent-TYPE:  image/png ";
        assert_eq!(
            header_value(head, "Content-Type").as_deref(),
            Some("image/png")
        );
        assert!(!is_text_type("image/png"));
        assert!(!is_text_type("application/octet-stream"));
        for ok in [
            "",
            "text/html; charset=utf-8",
            "application/json",
            "application/problem+json",
            "image/svg+xml",
            "Application/JavaScript",
        ] {
            assert!(is_text_type(ok), "{ok}");
        }
    }

    fn policy(allow: &[&str], deny: &[&str]) -> ScopePolicy {
        let list = |h: &[&str]| h.iter().map(|h| h.to_string()).collect();
        ScopePolicy::new(list(allow), list(deny), false)
    }

    fn rule(kind: ScopeRuleKind, host: &str) -> ScopeRule {
        ScopeRule::try_from(policy::ScopeRuleSpec {
            kind,
            enabled: true,
            protocol: policy::ScopeProtocol::Any,
            host: host.to_string(),
            host_regex: false,
            port: None,
            path: String::new(),
        })
        .unwrap()
    }

    #[test]
    fn a_host_named_in_the_allow_list_offers_only_remove() {
        let p = policy(&["Shop.test", "api.test"], &[]);
        assert_eq!(scope_item(Some(&p), "shop.test"), Some(ScopeItem::Remove));
        // An entry without a port names the host on any port.
        assert_eq!(
            scope_item(Some(&p), "api.test:8443"),
            Some(ScopeItem::Remove)
        );
    }

    #[test]
    fn a_host_out_of_scope_offers_only_add() {
        let p = policy(&["api.test:8443"], &[]);
        assert_eq!(scope_item(Some(&p), "shop.test"), Some(ScopeItem::Add));
        // A port-qualified entry does not name the host on another port.
        assert_eq!(scope_item(Some(&p), "api.test:80"), Some(ScopeItem::Add));
        assert_eq!(
            scope_item(Some(&policy(&[], &[])), "shop.test"),
            Some(ScopeItem::Add)
        );
    }

    #[test]
    fn a_host_under_a_wildcard_entry_is_in_scope_by_that_entry() {
        let p = policy(&["*.shop.test"], &[]);
        assert_eq!(
            scope_item(Some(&p), "api.shop.test"),
            Some(ScopeItem::ByRule("*.shop.test".to_string()))
        );
        // Named as well as covered: taking the name out leaves the wildcard.
        let p = policy(&["*.shop.test", "api.shop.test"], &[]);
        assert_eq!(
            scope_item(Some(&p), "api.shop.test"),
            Some(ScopeItem::ByRule("*.shop.test".to_string()))
        );
    }

    #[test]
    fn a_host_under_an_include_rule_is_in_scope_by_that_rule() {
        let p = policy(&[], &[]).with_rules(vec![rule(ScopeRuleKind::Include, "*.lab.test")]);
        assert_eq!(
            scope_item(Some(&p), "a.lab.test"),
            Some(ScopeItem::ByRule("*.lab.test".to_string()))
        );
    }

    #[test]
    fn a_denied_or_excluded_host_is_not_offered_add() {
        let p = policy(&["*.shop.test"], &["admin.shop.test"]);
        assert_eq!(
            scope_item(Some(&p), "admin.shop.test"),
            Some(ScopeItem::Excluded("the deny list".to_string()))
        );
        let p = policy(&[], &[]).with_rules(vec![rule(ScopeRuleKind::Exclude, "cdn.test")]);
        assert_eq!(
            scope_item(Some(&p), "cdn.test"),
            Some(ScopeItem::Excluded("rule cdn.test".to_string()))
        );
    }

    /// `http://*.com/` is a URL a page can make the browser ask for; its host as an allow
    /// entry would be a wildcard over every `.com` host.
    #[test]
    fn a_host_that_reads_as_a_wildcard_gets_no_scope_item() {
        let scope = policy(&["shop.test"], &[]);
        assert_eq!(scope_item(Some(&scope), "*.com"), None);
        assert_eq!(scope_item(Some(&scope), "*.shop.test."), None);
    }

    fn post(head: &str, body: &str) -> Message {
        Message::from_raw(
            "https://shop.test/cart",
            format!("POST /cart HTTP/1.1\r\nHost: shop.test\r\n{head}\r\n{body}"),
            None,
            "Proxy",
        )
    }

    /// No control character but the line breaks that join the command's lines.
    fn only_line_breaks(command: &str) -> bool {
        !command.chars().any(|c| c.is_control() && c != '\n')
    }

    #[test]
    fn a_body_a_terminal_would_act_on_goes_through_printf() {
        let c = curl(&post("", "a\x15; touch /tmp/pwned\n"));
        assert!(only_line_breaks(&c), "{c:?}");
        assert!(c.starts_with("printf -- '"), "{c}");
        assert!(c.contains("\\025"), "{c}");
        assert!(c.contains("--data-binary @-"), "{c}");
        assert!(!c.contains("--data-raw"), "{c}");
    }

    #[test]
    fn control_characters_leave_header_values() {
        let c = curl(&post("X-A: one\x15two\x0fthree\r\n", ""));
        assert!(only_line_breaks(&c), "{c:?}");
        assert!(c.contains("-H 'X-A: one two three'"), "{c}");
    }

    #[test]
    fn a_binary_body_starting_with_a_dash_is_printf_data_not_an_option() {
        let m = Message {
            request_body: Some(b"-X\x00\xff".to_vec()),
            ..post("", "")
        };
        let c = curl(&m);
        assert!(only_line_breaks(&c), "{c:?}");
        assert!(c.starts_with("printf -- '-X\\000\\377' | curl"), "{c}");
        assert!(c.contains("--data-binary @-"), "{c}");
    }

    #[test]
    fn a_raw_message_reads_its_method_host_headers_and_body() {
        let m = Message::from_raw(
            "https://user@shop.test:8443/cart?x=1",
            "POST /cart?x=1 HTTP/1.1\r\nHost: shop.test:8443\r\nX-A: 1\r\n\r\nq=1".to_string(),
            None,
            "Intercept",
        );
        assert_eq!(m.method, "POST");
        assert_eq!(m.host, "shop.test:8443");
        assert_eq!(m.headers().get("x-a"), Some("1"));
        assert_eq!(m.body(), b"q=1");
        let c = curl(&m);
        assert!(c.contains("-X 'POST'"));
        assert!(c.contains("-H 'X-A: 1'"));
        assert!(!c.contains("Host:"));
        assert!(c.contains("--data-raw 'q=1'"));
    }
}

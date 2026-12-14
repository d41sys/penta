//! An HTTP message as the tools pass it to each other, and the one menu every message row
//! and body opens (Open Suite's message context menu, `HistoryContextMenu.java`).
//!
//! A caller builds a [`Message`] from what it holds and hands it with a [`MenuKind`] (what else
//! the caller supports) to [`menu`]. A row that has only the recorded exchange's summary passes
//! [`Message::from_record`]: the menu reads the exchange in full before it sends or copies it.
//!
//! The kit's menus do not scroll, so the menu keeps to about nine rows: the tools but Repeater
//! go under Send to, notes and tags under Annotate, the copies under Copy as, and a caller's
//! entries, when there are more than [`EXTRA_FLAT`], under a submenu named by the message's
//! source. No submenu holds another.

use std::rc::Rc;

use penta_core::store::TrafficAnnotationPatch;
use penta_core::{HeaderList, TrafficRecord};
use penta_proxy::codegen::{pastes_as_typed, printf_command, shell_escape, shell_line};
use penta_proxy::{ReplayRequest, SnippetLang, generate_request_snippet};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx};

use penta_policy::{ScopePolicy, ScopeRule, ScopeRuleKind};

use crate::App;
use crate::host::{Detail, record_url};
use crate::panes::organizer::OrganizerItemDetail;
use crate::panes::{
    Pane, comparer, decoder, history, intruder, logger, organizer, poc, repeater, sequencer,
    settings,
};
use crate::theme;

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
            request_body: Some(d.request_body.clone()),
            response: (!d.response_text.is_empty()).then(|| d.response_text.clone()),
            record: Some(d.record.id),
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

/// What the caller supports beyond the items every message has (scope, Send to, Copy).
#[derive(Default)]
pub struct MenuKind {
    /// The recorded exchanges Highlight colours (the whole choice when the menu's row is in
    /// it) and the target's colour; `None`: no Highlight.
    highlight: Option<(Vec<i64>, String)>,
    note: Option<(String, Press)>,
    annotate: Vec<MenuOption<App>>,
    extra: Vec<MenuOption<App>>,
    delete: Option<(String, Press)>,
}

impl MenuKind {
    /// Highlight › the colours, written to the annotations of the exchanges `ids`; `current`
    /// is the target's colour ("" for none).
    pub fn highlight(mut self, ids: Vec<i64>, current: &str) -> Self {
        self.highlight = Some((ids, current.to_string()));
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

    /// The caller's own entries, after Annotate and Highlight. More than [`EXTRA_FLAT`] go in
    /// a submenu named by the message's source (the caller: "Intercept" › Forward, Drop…).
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

/// The most entries of the caller's the menu shows at its top level; more go in a submenu.
pub const EXTRA_FLAT: usize = 3;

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
        .map_or_else(|| "a scope rule".to_string(), |r| r.spec().host.clone())
}

/// What keeps `host` out of `policy` even with the host on the allow list.
fn excluding(policy: &ScopePolicy, host: &str) -> String {
    if policy.denies(host) {
        return "the deny list".to_string();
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
        .map_or_else(
            || "a scope rule".to_string(),
            |r| format!("rule {}", r.spec().host),
        )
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
        ScopeItem::Add => MenuOption::new("Add host to scope")
            .on_press(move |s: &mut App, _| change_scope(s, name.clone(), true)),
        ScopeItem::Remove => MenuOption::new("Remove host from scope")
            .on_press(move |s: &mut App, _| change_scope(s, name.clone(), false)),
        ScopeItem::ByRule(rule) => MenuOption::new(format!("In scope by {rule}, edit scope…"))
            .on_press(|s: &mut App, act| settings::open_section(s, act, settings::Section::Scope)),
        ScopeItem::Excluded(by) => MenuOption::new(format!("Kept out by {by}, edit scope…"))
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
            Ok(()) if add => app.toast(Tone::Success, format!("{name} added to scope")),
            Ok(()) => app.toast(Tone::Success, format!("{name} removed from scope")),
            Err(e) => app.toast(Tone::Danger, format!("Scope not saved: {e}")),
        });
    });
}

/// Run `then` with `msg` read in full: as it is, or read from its record first.
fn with_read(
    app: &mut App,
    act: &mut Act,
    msg: &Message,
    then: impl FnOnce(&mut App, &mut Act, &Message) + Send + 'static,
) {
    let Some(id) = msg.record.filter(|_| !msg.is_read()) else {
        then(app, act, msg);
        return;
    };
    let Some(host) = app.host.clone() else { return };
    let source = msg.source.clone();
    app.spawn(
        host.traffic_detail(id),
        move |app, act, result| match result {
            Ok(d) => then(app, act, &Message::from_detail(&d, &source)),
            Err(e) => app.toast(Tone::Danger, format!("Could not read #{id}: {e}")),
        },
    );
}

/// Read `msg` if it needs it, then load it into `to`.
pub fn send_read(app: &mut App, act: &mut Act, to: Pane, msg: &Message, part: Part) {
    with_read(app, act, msg, move |app, act, m| {
        send(app, act, to, m, part)
    });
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
                logger::annotated(app, &what);
            }
            Err(e) => app.toast(Tone::Danger, format!("Highlight not saved: {e}")),
        },
    );
}

fn title_case(word: &str) -> String {
    let mut out = word.to_string();
    if let Some(first) = out.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    out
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
/// window (the kit's menus do not scroll): the URL, scope (one item), Send to Repeater, Send to
/// › the other tools, Annotate › the note and the caller's annotations, Highlight › the
/// colours, the caller's entries (a submenu named by the message's source when more than
/// [`EXTRA_FLAT`]), Delete, Copy URL,
/// Copy as › curl and code. No submenu holds another.
pub fn menu(app: &App, _cx: &Cx, msg: &Message, kind: MenuKind) -> Vec<MenuOption<App>> {
    let msg = Rc::new(msg.clone());
    let mut items = vec![MenuOption::heading(heading(&msg.url))];
    if let Some(scope) = scope_option(app, &msg.host) {
        items.push(MenuOption::separator());
        items.push(scope);
    }
    items.push(MenuOption::separator());
    items.push(
        send_item("Send to Repeater", &msg, Pane::Repeater, Part::Request)
            .icon(Builtin::Send)
            .hint(TO_REPEATER),
    );
    items.push(MenuOption::new("Send to").submenu(send_to(&msg)));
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
    if !notes.is_empty() || highlight.is_some() {
        items.push(MenuOption::separator());
    }
    if !notes.is_empty() {
        items.push(MenuOption::new("Annotate").submenu(notes));
    }
    if let Some((ids, current)) = highlight {
        items.push(MenuOption::new("Highlight").submenu(colors(ids, &current)));
    }
    if !extra.is_empty() {
        items.push(MenuOption::separator());
        if extra.len() > EXTRA_FLAT {
            items.push(MenuOption::new(msg.source.clone()).submenu(extra));
        } else {
            items.extend(extra);
        }
    }
    if let Some((label, press)) = delete {
        items.push(MenuOption::separator());
        items.push(
            MenuOption::new(label)
                .icon(Builtin::Trash)
                .danger(true)
                .on_press(move |s: &mut App, act| press(s, act)),
        );
    }
    items.push(MenuOption::separator());
    let url = msg.url.clone();
    items.push(MenuOption::new("Copy URL").icon(Builtin::Copy).on_press(
        move |s: &mut App, act| {
            act.copy(url.clone());
            s.toast(Tone::Neutral, "URL copied");
        },
    ));
    items.push(MenuOption::new("Copy as").submenu(copies(&msg)));
    items
}

/// Send to › every tool but Repeater (which has its own item): Intruder, Sequencer, Comparer
/// (the request, and the response when there is one), Decoder, Organizer, the CSRF PoC.
fn send_to(msg: &Rc<Message>) -> Vec<MenuOption<App>> {
    let mut items = vec![
        send_item("Intruder", msg, Pane::Intruder, Part::Request).hint(TO_INTRUDER),
        send_item("Sequencer", msg, Pane::Sequencer, Part::Request),
        send_item("Comparer (request)", msg, Pane::Comparer, Part::Request),
    ];
    if msg.response.is_some() || !msg.is_read() {
        items.push(send_item(
            "Comparer (response)",
            msg,
            Pane::Comparer,
            Part::Response,
        ));
    }
    items.push(send_item("Decoder", msg, Pane::Decoder, Part::Request));
    if msg.source != "Organizer" {
        items.push(send_item("Organizer", msg, Pane::Organizer, Part::Request).hint(TO_ORGANIZER));
    }
    items.push(send_item(
        "Generate CSRF PoC",
        msg,
        Pane::Poc,
        Part::Request,
    ));
    items
}

/// Highlight › the colours, the current one checked, then None.
fn colors(ids: Vec<i64>, current: &str) -> Vec<MenuOption<App>> {
    let ids = Rc::new(ids);
    let mut items: Vec<MenuOption<App>> = theme::HIGHLIGHTS
        .into_iter()
        .map(|name| {
            let ids = Rc::clone(&ids);
            MenuOption::new(title_case(name))
                .checked(current == name)
                .on_press(move |s: &mut App, _| annotate_color(s, ids.to_vec(), name))
        })
        .collect();
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new("None")
            .disabled(current.is_empty())
            .on_press(move |s: &mut App, _| annotate_color(s, ids.to_vec(), "")),
    );
    items
}

/// Copy as › a curl command, then code in each language (auth headers redacted).
fn copies(msg: &Rc<Message>) -> Vec<MenuOption<App>> {
    let for_curl = Rc::clone(msg);
    let mut items = vec![
        MenuOption::new("curl command").on_press(move |s: &mut App, act| {
            with_read(s, act, &for_curl, |s, act, m| {
                act.copy(curl(m));
                s.toast(Tone::Neutral, "curl command copied");
            });
        }),
    ];
    items.extend(LANGS.iter().map(|&(lang, name)| {
        let msg = Rc::clone(msg);
        MenuOption::new(name).on_press(move |s: &mut App, act| {
            with_read(s, act, &msg, move |s, act, m| {
                act.copy(code(m, lang));
                s.toast(
                    Tone::Neutral,
                    format!("Copied as {name}, auth headers redacted"),
                );
            });
        })
    }));
    items
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn policy(allow: &[&str], deny: &[&str]) -> ScopePolicy {
        let list = |h: &[&str]| h.iter().map(|h| h.to_string()).collect();
        ScopePolicy::new(list(allow), list(deny), false)
    }

    fn rule(kind: ScopeRuleKind, host: &str) -> ScopeRule {
        ScopeRule::try_from(penta_policy::ScopeRuleSpec {
            kind,
            enabled: true,
            protocol: penta_policy::ScopeProtocol::Any,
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

    #[test]
    fn no_workspace_scope_offers_no_scope_item() {
        assert_eq!(scope_item(None, "shop.test"), None);
        assert_eq!(scope_item(Some(&policy(&["shop.test"], &[])), ""), None);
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
    fn a_plain_json_body_with_a_line_break_stays_data_raw() {
        let c = curl(&post(
            "Content-Type: application/json\r\n",
            "{\"a\": 1,\n \"b\": 2}",
        ));
        assert!(c.starts_with("curl "), "{c}");
        assert!(c.contains("--data-raw '{\"a\": 1,\n \"b\": 2}'"), "{c}");
        assert!(!c.contains("printf"), "{c}");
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

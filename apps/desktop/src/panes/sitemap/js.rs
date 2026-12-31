//! The Site map's JavaScript tab: what the scripts History holds from the chosen host name
//! (`proxy::js_report`), as one list. Pressing a line shows the exchange it was found in under
//! the list. The report is read off the UI thread; nothing is sent but the source maps the
//! person asks for.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use proxy::js_report::{
    ExternalMap, JsCache, JsPackage, JsReport, Left, MAX_MAP_FETCHES, MapFault, MapRefusal,
    MapState, VersionFrom, fetch_source_maps, js_report, names_handle,
};
use proxy::replay::ReplayOptions;
use weft::kit::Tone;
use weft::{Act, Cursor, Cx, El, col, list};

use super::{load_chosen, open_in_repeater};
use crate::App;
use crate::host::{Host, stoppable};
use crate::panes::repeater;
use ui::{self, FadeScroll, Kind, Tokens, grid, space};

/// The longest one map may take to answer.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Each map address a press took up, with how it went.
type Sent = Vec<(String, Result<u16, MapRefusal>)>;

/// A line of the list that stands for something found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Item {
    Endpoint(usize),
    Secret(usize),
    Package(usize),
    Map(usize),
    Left(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Line {
    Heading(&'static str, usize),
    Item(Item),
}

#[derive(Default)]
pub(super) struct State {
    cache: Arc<Mutex<JsCache>>,
    /// `scheme://host[:port]` of the host the report is of, or being read.
    origin: Option<String>,
    report: Option<Rc<JsReport>>,
    lines: Rc<[Line]>,
    error: Option<String>,
    pub(super) loading: bool,
    /// History changed while the report was being read.
    stale: bool,
    /// The hosts whose maps are being asked for, also while another host is on show.
    fetching: HashSet<String>,
    /// The maps that were not read from their server, by address, with why.
    refused: HashMap<String, MapRefusal>,
    /// Which read this is: an answer for an earlier one is dropped.
    request: u64,
    pub(super) chosen: Option<Item>,
}

impl State {
    /// Whether the maps of the host on show are being asked for.
    fn is_fetching(&self) -> bool {
        self.origin
            .as_ref()
            .is_some_and(|origin| self.fetching.contains(origin))
    }

    /// The recorded exchange the chosen line was found in.
    pub(super) fn exchange(&self) -> Option<i64> {
        let report = self.report.as_ref()?;
        match self.chosen? {
            Item::Endpoint(i) => report.endpoints.get(i).map(|e| e.found.exchange),
            Item::Secret(i) => report.secrets.get(i).map(|s| s.found.exchange),
            Item::Package(i) => report.packages.get(i).map(|p| p.found.exchange),
            Item::Map(i) => report.external_maps.get(i).map(|m| match m.state {
                MapState::NotFetched => m.script,
                MapState::Read { exchange }
                | MapState::Answered { exchange, .. }
                | MapState::Unread { exchange } => exchange,
            }),
            Item::Left(i) => match report.left.get(i)? {
                Left::TooBig { exchange }
                | Left::Unreadable { exchange }
                | Left::CutInHistory { exchange }
                | Left::MapRef { exchange }
                | Left::BadMap { exchange, .. } => Some(*exchange),
                _ => None,
            },
        }
    }

    fn take(&mut self, report: JsReport) {
        if self.report.as_deref() == Some(&report) {
            return;
        }
        let lines = lines_of(&report);
        // The line chosen stays chosen where the new report puts it.
        self.chosen = self.chosen.and_then(|chosen| {
            let was = identity(self.report.as_deref()?, chosen)?;
            lines.iter().find_map(|line| match line {
                Line::Item(item) if identity(&report, *item).as_ref() == Some(&was) => Some(*item),
                _ => None,
            })
        });
        self.lines = lines.into();
        self.report = Some(Rc::new(report));
    }
}

/// What a line stands for, whatever its place in a report.
#[derive(PartialEq, Eq)]
enum Identity<'a> {
    Endpoint(&'a str, &'a str),
    Secret(&'a str, &'a str, Option<&'a str>),
    Package(&'a str, Option<&'a str>),
    Map(&'a str),
    Left(&'a Left),
}

fn identity(report: &JsReport, item: Item) -> Option<Identity<'_>> {
    Some(match item {
        Item::Endpoint(i) => {
            let e = report.endpoints.get(i)?;
            Identity::Endpoint(&e.origin, &e.path)
        }
        Item::Secret(i) => {
            let s = report.secrets.get(i)?;
            Identity::Secret(&s.rule, &s.masked, s.found.source.as_deref())
        }
        Item::Package(i) => {
            let p = report.packages.get(i)?;
            Identity::Package(&p.name, p.version.as_deref())
        }
        Item::Map(i) => Identity::Map(&report.external_maps.get(i)?.url),
        Item::Left(i) => Identity::Left(report.left.get(i)?),
    })
}

fn lines_of(report: &JsReport) -> Vec<Line> {
    let mut lines = Vec::new();
    let mut section = |key: &'static str, items: Vec<Item>| {
        if !items.is_empty() {
            lines.push(Line::Heading(key, items.len()));
            lines.extend(items.into_iter().map(Line::Item));
        }
    };
    let endpoints = |called: bool| {
        report
            .endpoints
            .iter()
            .enumerate()
            .filter(|(_, e)| e.called == called)
            .map(|(i, _)| Item::Endpoint(i))
            .collect()
    };
    section("sitemap.js.uncalled", endpoints(false));
    section(
        "sitemap.js.secrets",
        (0..report.secrets.len()).map(Item::Secret).collect(),
    );
    section(
        "sitemap.js.packages",
        (0..report.packages.len()).map(Item::Package).collect(),
    );
    section(
        "sitemap.js.maps",
        (0..report.external_maps.len()).map(Item::Map).collect(),
    );
    section("sitemap.js.called", endpoints(true));
    section(
        "sitemap.js.left",
        (0..report.left.len()).map(Item::Left).collect(),
    );
    lines
}

impl Host {
    /// What the recorded JavaScript of `origin` says, reading only what `cache` does not hold.
    fn js_report(
        &self,
        origin: String,
        cache: Arc<Mutex<JsCache>>,
    ) -> impl Future<Output = Result<JsReport, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
                js_report(&store, &blobs, &origin, &mut cache)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Ask for `maps` as [`fetch_source_maps`] allows, under the workspace's scope, paced and
    /// recorded. Returns each address it took up, with how it went.
    fn js_fetch_maps(
        &self,
        maps: Vec<ExternalMap>,
    ) -> impl Future<Output = Result<Sent, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let sessions = Arc::clone(&self.sessions);
        let traffic = self.traffic();
        let vault = self.vault.for_operator();
        stoppable(policy::stop::WorkKind::Replay, async move {
            let controls = traffic.controls().await?;
            let policy = scope.lock().await.clone();
            Ok(fetch_source_maps(
                &maps,
                &policy,
                &store,
                ReplayOptions {
                    blobs: Some(&blobs),
                    bus: Some(&bus),
                    pipeline: Some(&controls),
                    vault_broker: Some(&vault),
                    sessions: Some(&sessions),
                    login: proxy::LoginUse::Rules,
                    timeout: Some(FETCH_TIMEOUT),
                    ..ReplayOptions::default()
                },
            )
            .await)
        })
    }
}

/// The tab is on screen or the host chosen changed: read that host's report unless it is the
/// one shown.
pub(super) fn open(app: &mut App) {
    if !app.sitemap.on_javascript() {
        return;
    }
    let origin = app.sitemap.selected_origin();
    if app.sitemap.js.origin == origin {
        return;
    }
    let s = &mut app.sitemap.js;
    *s = State {
        cache: Arc::clone(&s.cache),
        fetching: std::mem::take(&mut s.fetching),
        origin,
        request: s.request + 1,
        ..State::default()
    };
    run(app);
}

/// History changed: read the shown host's report again.
pub(super) fn refresh(app: &mut App) {
    if !app.sitemap.on_javascript() {
        return;
    }
    if app.sitemap.js.origin != app.sitemap.selected_origin() {
        open(app);
    } else if app.sitemap.js.loading {
        app.sitemap.js.stale = true;
    } else {
        run(app);
    }
}

fn run(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.sitemap.js;
    let Some(origin) = s.origin.clone() else {
        return;
    };
    s.loading = true;
    s.stale = false;
    s.request += 1;
    let request = s.request;
    let cache = Arc::clone(&s.cache);
    app.spawn(host.js_report(origin, cache), move |app, _, result| {
        let s = &mut app.sitemap.js;
        if s.request != request {
            return;
        }
        s.loading = false;
        match result {
            Ok(report) => {
                s.error = None;
                s.take(report);
                load_chosen(app);
            }
            Err(e) => {
                s.error = Some(e);
                app.read_failed();
            }
        }
        if app.sitemap.js.stale {
            refresh(app);
        }
    });
}

/// The maps the button would ask for: those not asked in vain yet, else all of them again.
fn wanted_maps<'a>(s: &State, report: &'a JsReport) -> Vec<&'a ExternalMap> {
    let wanted = || report.external_maps.iter().filter(|m| m.wanted());
    let fresh: Vec<&ExternalMap> = wanted()
        .filter(|m| !s.refused.contains_key(&m.url))
        .collect();
    if fresh.is_empty() {
        wanted().collect()
    } else {
        fresh
    }
}

fn fetch(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let Some(report) = app.sitemap.js.report.clone() else {
        return;
    };
    let maps: Vec<ExternalMap> = wanted_maps(&app.sitemap.js, &report)
        .into_iter()
        .cloned()
        .collect();
    let Some(origin) = app.sitemap.js.origin.clone() else {
        return;
    };
    if maps.is_empty() || !app.sitemap.js.fetching.insert(origin.clone()) {
        return;
    }
    app.spawn(host.js_fetch_maps(maps), move |app, _, result| {
        app.sitemap.js.fetching.remove(&origin);
        let here = app.sitemap.js.origin.as_ref() == Some(&origin);
        match result {
            Ok(sent) => {
                let mut read = 0;
                let mut failed = None;
                for (url, result) in sent {
                    let why = match result {
                        Ok(status) if (200..300).contains(&status) => {
                            read += 1;
                            app.sitemap.js.refused.remove(&url);
                            continue;
                        }
                        // History has the answer; the row says the status.
                        Ok(status) => {
                            failed.get_or_insert(format!("HTTP {status}"));
                            continue;
                        }
                        Err(why) => why,
                    };
                    failed.get_or_insert_with(|| refusal_words(app, &why));
                    if here {
                        app.sitemap.js.refused.insert(url, why);
                    }
                }
                match failed {
                    None => app.toast(
                        Tone::Success,
                        app.plural("sitemap.js.fetched", read as f64, &[("count", &read)]),
                    ),
                    Some(why) => app.toast(
                        Tone::Danger,
                        app.format("sitemap.js.fetch_failed", &[("error", &why)]),
                    ),
                }
            }
            Err(why) => app.toast(
                Tone::Danger,
                app.format("sitemap.js.fetch_failed", &[("error", &why)]),
            ),
        }
        if here {
            refresh(app);
        }
    });
}

fn refusal_words(app: &App, why: &MapRefusal) -> String {
    match why {
        MapRefusal::Handle => app.text("sitemap.js.refusal.handle").to_string(),
        MapRefusal::Undeclared => app.text("sitemap.js.refusal.undeclared").to_string(),
        MapRefusal::Send(why) => why.clone(),
    }
}

fn choose(app: &mut App, item: Item) {
    app.sitemap.js.chosen = Some(item);
    load_chosen(app);
}

/// The request for an endpoint nobody called, as Repeater holds it.
fn draft(origin: &str, path: &str) -> (String, String) {
    // The extractor keeps no path with a space or a control character in it.
    let host = origin.split_once("://").map_or(origin, |(_, h)| h);
    (
        format!("{origin}{path}"),
        format!("GET {path} HTTP/1.1\nHost: {host}\n\n"),
    )
}

/// What the header's "Open in Repeater" sends: the chosen endpoint nobody has called as a new
/// request, else the exchange the chosen line was found in.
pub(super) fn can_send(app: &App) -> bool {
    app.sitemap.js.exchange().is_some()
}

pub(super) fn send_to_repeater(app: &mut App, act: &mut Act) {
    let s = &app.sitemap.js;
    let Some(report) = &s.report else { return };
    if let Some(Item::Endpoint(i)) = s.chosen
        && let Some(e) = report.endpoints.get(i)
        && !e.called
    {
        let (url, request) = draft(&e.origin, &e.path);
        // The report holds none; Repeater sends with the vault, so look again.
        if names_handle(&url) || names_handle(&request) {
            app.toast(Tone::Danger, app.text("sitemap.js.draft_refused"));
        } else {
            repeater::load_request(app, act, &url, request, Vec::new());
        }
    } else if let Some(id) = s.exchange() {
        open_in_repeater(app, id);
    }
}

fn left_words(cx: &Cx, left: &Left) -> String {
    match left {
        Left::TooBig { exchange } => cx.format("sitemap.js.left.too_big", &[("id", exchange)]),
        Left::Unreadable { exchange } => {
            cx.format("sitemap.js.left.unreadable", &[("id", exchange)])
        }
        Left::CutInHistory { exchange } => cx.format("sitemap.js.left.cut", &[("id", exchange)]),
        Left::MapRef { exchange } => cx.format("sitemap.js.left.map_ref", &[("id", exchange)]),
        Left::BadMap { exchange, fault } => cx.format(
            match fault {
                MapFault::NotAMap => "sitemap.js.left.not_a_map",
                MapFault::BadData => "sitemap.js.left.bad_data",
                MapFault::TooManySources => "sitemap.js.left.sources",
            },
            &[("id", exchange)],
        ),
        Left::Responses { count } => cx.plural(
            "sitemap.js.left.responses",
            *count as f64,
            &[("count", count)],
        ),
        Left::Endpoints => cx.text("sitemap.js.left.endpoints").to_string(),
        Left::Secrets => cx.text("sitemap.js.left.secrets").to_string(),
        Left::Packages => cx.text("sitemap.js.left.packages").to_string(),
        Left::Maps => cx.text("sitemap.js.left.maps").to_string(),
        Left::BadAddresses { count } => cx.plural(
            "sitemap.js.left.bad_addresses",
            *count as f64,
            &[("count", count)],
        ),
        Left::Uncompared { count } => cx.plural(
            "sitemap.js.left.uncompared",
            *count as f64,
            &[("count", count)],
        ),
    }
}

fn columns<'c>() -> [grid::Col<'c>; 4] {
    [
        grid::Col::text("", 112.0).drops(2),
        grid::Col::fill("", 160.0),
        grid::Col::text("", 200.0).drops(3),
        grid::Col::text("", 0.0),
    ]
}

fn found_words(found: &proxy::js_report::Found) -> String {
    let mut words = match &found.source {
        Some(source) => source.clone(),
        None => format!("#{}", found.exchange),
    };
    if let Some(line) = found.line {
        words.push_str(&format!(":{line}"));
    }
    // The other host first, so that a short column still says it is not this one's file.
    match &found.from {
        Some(from) => {
            let host = from.split_once("://").map_or(from.as_str(), |(_, h)| h);
            format!("{host} {words}")
        }
        None => words,
    }
}

/// A package and, with a version, where that was read: the vulnerabilities hold only if it
/// was read right.
fn package_words(cx: &Cx, p: &JsPackage) -> String {
    let comment = p.version_from == Some(VersionFrom::Comment);
    if p.vulnerabilities.is_empty() {
        return match p.version_from {
            None => p.name.clone(),
            Some(VersionFrom::Comment) => {
                cx.format("sitemap.js.package.comment", &[("name", &p.name)])
            }
            Some(VersionFrom::FileName) => {
                cx.format("sitemap.js.package.file_name", &[("name", &p.name)])
            }
        };
    }
    let ids: Vec<&str> = p.vulnerabilities.iter().map(|v| v.id).collect();
    let key = if comment {
        "sitemap.js.package.vuln_comment"
    } else {
        "sitemap.js.package.vuln_file"
    };
    cx.format(key, &[("name", &p.name), ("ids", &ids.join(", "))])
}

/// One line as a row of the table: what it is, the thing itself and where it was found.
fn item_row(
    cx: &Cx,
    report: &JsReport,
    refused: &HashMap<String, MapRefusal>,
    origin: &str,
    item: Item,
    chosen: bool,
    room: f32,
) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let cols = columns();
    let table = grid::Table::new(&ink, &cols).fit(room);
    let severity_ink = |severity: &str| match severity {
        "critical" | "high" => t.colors.danger,
        "medium" => t.colors.warning,
        _ => ink.muted,
    };
    let mut main_ink = ink.body;
    let (tag, tag_ink, main, detail, detail_ink) = match item {
        Item::Endpoint(i) => {
            let e = &report.endpoints[i];
            let main = if e.origin == origin {
                e.shown.clone()
            } else {
                format!("{}{}", e.origin, e.shown)
            };
            // The heading says whether it was called.
            (
                String::new(),
                ink.muted,
                main,
                found_words(&e.found),
                ink.muted,
            )
        }
        Item::Secret(i) => {
            let s = &report.secrets[i];
            let key = match s.severity.as_str() {
                "critical" => "findings.severity.critical",
                "high" => "findings.severity.high",
                "medium" => "findings.severity.medium",
                "low" => "findings.severity.low",
                _ => "findings.severity.info",
            };
            (
                cx.text(key).to_string(),
                severity_ink(&s.severity),
                format!("{}: {}", s.title, s.masked),
                found_words(&s.found),
                ink.muted,
            )
        }
        Item::Package(i) => {
            let p = &report.packages[i];
            if !p.vulnerabilities.is_empty() {
                main_ink = t.colors.danger;
            }
            (
                p.version.clone().unwrap_or_else(|| "—".to_string()),
                ink.body,
                package_words(cx, p),
                found_words(&p.found),
                ink.muted,
            )
        }
        Item::Map(i) => {
            let m = &report.external_maps[i];
            let why = refused.get(&m.url).filter(|_| m.wanted());
            let (tag, color) = match (why, m.state) {
                (Some(MapRefusal::Send(_)), _) => ("sitemap.js.map.failed", t.colors.danger),
                (Some(_), _) => ("sitemap.js.map.refused", t.colors.danger),
                (None, MapState::NotFetched) => ("sitemap.js.map.not_fetched", t.colors.warning),
                (None, MapState::Read { .. }) => ("sitemap.js.map.read", ink.muted),
                (None, MapState::Answered { .. }) => ("sitemap.js.map.answered", t.colors.danger),
                (None, MapState::Unread { .. }) => ("sitemap.js.map.unread", t.colors.danger),
            };
            let detail = match (why, m.state) {
                (Some(MapRefusal::Handle), _) => cx.text("sitemap.js.refusal.handle").to_string(),
                (Some(MapRefusal::Undeclared), _) => {
                    cx.text("sitemap.js.refusal.undeclared").to_string()
                }
                (Some(MapRefusal::Send(why)), _) => why.clone(),
                (None, MapState::Answered { status, .. }) => status.to_string(),
                (None, _) => format!("#{}", m.script),
            };
            (
                cx.text(tag).to_string(),
                color,
                m.shown.clone(),
                detail,
                ink.muted,
            )
        }
        Item::Left(i) => (
            String::new(),
            ink.muted,
            report
                .left
                .get(i)
                .map(|l| left_words(cx, l))
                .unwrap_or_default(),
            String::new(),
            ink.muted,
        ),
    };
    let mut main_cell = grid::mono(&ink, main.clone(), main_ink);
    if matches!(item, Item::Left(_)) {
        main_cell = grid::words(&ink, main.clone(), ink.muted);
    }
    table.row(
        chosen,
        [
            Some(grid::words(&ink, tag, tag_ink)),
            Some(main_cell.tooltip(main)),
            Some(grid::data(&ink, detail.clone(), detail_ink).tooltip(detail)),
            None,
        ],
    )
}

fn scroll_of(cx: &Cx, s: &State, origin: &str, width: f32) -> El<App> {
    let Some(report) = s.report.clone() else {
        return col();
    };
    let lines = Rc::clone(&s.lines);
    let count = lines.len();
    let chosen = s.chosen;
    let refused = s.refused.clone();
    let origin = origin.to_string();
    let rows = list(
        "sitemap-js-list",
        count,
        |i| format!("sitemap-js-row-{i}"),
        move |_app: &App, cx: &Cx, i| {
            let t = cx.theme();
            match lines[i] {
                Line::Heading(key, n) => col()
                    .key(format!("sitemap-js-row-{i}"))
                    .w_full()
                    .pad_xy(Tokens::of(t).inset, space::SM)
                    .child(ui::text::body_strong(t, cx.format(key, &[("count", &n)]))),
                Line::Item(item) => item_row(
                    cx,
                    &report,
                    &refused,
                    &origin,
                    item,
                    chosen == Some(item),
                    width,
                )
                .key(format!("sitemap-js-row-{i}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| choose(app, item))
                .on_double_click_with(move |app: &mut App, act| {
                    choose(app, item);
                    send_to_repeater(app, act);
                }),
            }
        },
    );
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "sitemap-js-scroll", ui::Surface::Island)
        .child(rows.w_full())
}

/// The tab's part, `width` wide.
pub(super) fn part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let s = &app.sitemap.js;
    let report = s.report.as_ref();
    let counted = report.filter(|r| r.scripts > 0).map(|r| {
        let scripts = cx.plural(
            "sitemap.js.scripts",
            r.scripts as f64,
            &[("count", &r.scripts)],
        );
        if r.maps == 0 {
            scripts
        } else {
            let maps = cx.plural("sitemap.js.read_maps", r.maps as f64, &[("count", &r.maps)]);
            format!("{scripts} · {maps}")
        }
    });
    let button = report.and_then(|r| {
        let asked = wanted_maps(s, r).len();
        (asked > 0).then(|| {
            let words = if s.is_fetching() {
                cx.text("sitemap.js.fetching").to_string()
            } else if asked > MAX_MAP_FETCHES {
                cx.format(
                    "sitemap.js.fetch_some",
                    &[("count", &MAX_MAP_FETCHES), ("total", &asked)],
                )
            } else {
                cx.text("sitemap.js.fetch").to_string()
            };
            ui::button(cx, "sitemap-js-fetch", &words, Kind::Quiet)
                .disabled(s.is_fetching())
                .on_press(|app: &mut App, _| fetch(app))
                .build(cx)
        })
    });
    let strip = ui::part::title_strip(
        t,
        "sitemap-js-strip",
        Some(cx.text("sitemap.js.title")),
        counted.as_deref(),
        None,
        button,
    );
    let part = ui::part("sitemap-js").bar(strip);

    let state = if app.sitemap.selected_node().is_none() {
        // Nothing to pick in an empty tree: no prompt to pick one.
        (!app.sitemap.visible.is_empty()).then(|| {
            ui::empty_state(
                cx,
                "sitemap-js-empty",
                cx.text("sitemap.js.select"),
                None,
                None,
            )
        })
    } else if let Some(e) = &s.error {
        Some(ui::empty_state(
            cx,
            "sitemap-js-error",
            cx.text("sitemap.js.failed"),
            Some(e),
            Some(
                ui::button(
                    cx,
                    "sitemap-js-retry",
                    cx.text("sitemap.try_again"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| run(app))
                .build(cx),
            ),
        ))
    } else {
        match report {
            None => Some(ui::empty_state(
                cx,
                "sitemap-js-loading",
                cx.text("sitemap.js.reading"),
                None,
                None,
            )),
            Some(r) if s.lines.is_empty() => Some(ui::empty_state(
                cx,
                "sitemap-js-none",
                cx.text(if r.scripts == 0 {
                    "sitemap.js.no_scripts"
                } else {
                    "sitemap.js.nothing"
                }),
                None,
                None,
            )),
            Some(_) => None,
        }
    };
    match state {
        Some(state) => part.body([state]).build(t),
        None if s.report.is_none() => part.build(t),
        None => {
            let origin = s.origin.as_deref().unwrap_or_default();
            part.body([scroll_of(cx, s, origin, width.max(240.0))])
                .build(t)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::panes::Pane;

    fn record(app: &App, path: &str, body: &str) {
        record_on(app, "app.test:443", path, body);
    }

    fn record_on(app: &App, on: &str, path: &str, body: &str) {
        let host = app.host.as_ref().unwrap();
        let mut headers = domain::HeaderList::new();
        headers.push("Content-Type", "application/javascript");
        let record = domain::TrafficRecord {
            method: "GET".to_string(),
            host: on.to_string(),
            path: path.to_string(),
            status_code: 200,
            response_blob_hash: Some(
                host.blobs
                    .put(body.as_bytes(), &domain::blobs::pin())
                    .unwrap(),
            ),
            response_headers_json: headers.to_json(),
            scheme: if on.starts_with("127.") {
                domain::TrafficScheme::Http
            } else {
                domain::TrafficScheme::Https
            },
            state: domain::TrafficState::Complete,
            ..domain::TrafficRecord::default()
        };
        host.store
            .record_traffic_timed(&record, "", body, Some(1))
            .unwrap();
    }

    fn drive(rt: &mut weft::Runtime<App>, mut done: impl FnMut(&App) -> bool) {
        let started = std::time::Instant::now();
        while !done(rt.state()) {
            assert!(started.elapsed() < Duration::from_secs(20), "timed out");
            rt.run_proxied();
            rt.advance(0.05);
            rt.finish_rows();
            rt.frame();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn paths(app: &App) -> Vec<String> {
        app.sitemap.js.report.as_ref().map_or_else(Vec::new, |r| {
            r.endpoints.iter().map(|e| e.shown.clone()).collect()
        })
    }

    fn workspace() -> (tempfile::TempDir, weft::Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut rt = weft::Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        (temp, rt)
    }

    /// Open the Site map, choose its first host and show the JavaScript tab, to its report.
    fn show_first_host(rt: &mut weft::Runtime<App>) {
        rt.update(|app, act| app.open_pane(act, Pane::SiteMap));
        drive(rt, |app| !app.sitemap.visible.is_empty());
        let key = rt.state().sitemap.visible[0].key.clone();
        rt.update(|app, _| {
            super::super::select_node(app, key.clone());
            super::super::show_section(app, super::super::Section::Javascript);
            // The handler returns before anything is read.
            assert!(app.sitemap.js.loading && app.sitemap.js.report.is_none());
        });
        drive(rt, |app| !app.sitemap.js.loading);
    }

    fn settle(rt: &mut weft::Runtime<App>) {
        for _ in 0..20 {
            rt.advance(0.05);
            rt.finish_rows();
            rt.frame();
        }
    }

    fn chosen_path(app: &App) -> Option<String> {
        match app.sitemap.js.chosen? {
            Item::Endpoint(i) => Some(app.sitemap.js.report.as_ref()?.endpoints[i].shown.clone()),
            _ => None,
        }
    }

    #[test]
    fn the_tab_reads_each_script_once_keeps_the_chosen_line_and_drafts_an_uncalled_endpoint() {
        let (_temp, mut rt) = workspace();
        record(rt.state(), "/app.js", r#"fetch("/api/orders")"#);
        show_first_host(&mut rt);
        assert_eq!(paths(rt.state()), ["/api/orders"]);
        let read = |app: &App| app.sitemap.js.cache.lock().unwrap().responses_read();
        assert_eq!(read(rt.state()), 1);

        // A script recorded while the requests were on show is there on coming back, the one
        // already read is not read again, and the line chosen stays chosen where it moved to.
        rt.update(|app, _| {
            choose(app, Item::Endpoint(0));
            super::super::show_section(app, super::super::Section::Requests);
        });
        record(rt.state(), "/late.js", r#"fetch("/api/late")"#);
        rt.update(|app, _| super::super::show_section(app, super::super::Section::Javascript));
        drive(&mut rt, |app| !app.sitemap.js.loading);
        assert_eq!(paths(rt.state()), ["/api/late", "/api/orders"]);
        assert_eq!(read(rt.state()), 2);
        assert_eq!(chosen_path(rt.state()).as_deref(), Some("/api/orders"));

        rt.update(send_to_repeater);
        let started = std::time::Instant::now();
        while !format!("{:?}", rt.tree()).contains("GET /api/orders HTTP/1.1") {
            assert!(started.elapsed() < Duration::from_secs(20), "not drafted");
            rt.run_proxied();
            rt.advance(0.05);
            rt.frame();
        }
    }

    #[test]
    fn nothing_a_script_wrote_is_drafted_as_a_handle() {
        let (_temp, mut rt) = workspace();
        record(
            rt.state(),
            "/app.js",
            r#"fetch("/a/{{vault:env/api/key}}");fetch("/b?k={{vault:env/api/key}}");
               fetch("/c?k=%7B%7Bvault:env/api/key%7D%7D");
               fetch("https://other.test/d?k={{vault:env/api/key}}");fetch("/e?k={{secret:pw}}")"#,
        );
        show_first_host(&mut rt);
        let endpoints = rt
            .state()
            .sitemap
            .js
            .report
            .as_ref()
            .unwrap()
            .endpoints
            .len();
        assert_eq!(endpoints, 5, "{:?}", paths(rt.state()));
        for i in 0..endpoints {
            rt.update(|app, act| {
                choose(app, Item::Endpoint(i));
                send_to_repeater(app, act);
            });
            settle(&mut rt);
            let tree = format!("{:?}", rt.tree());
            assert!(tree.contains("HTTP/1.1"), "nothing drafted");
            assert!(!names_handle(&tree), "{:?}", paths(rt.state()));
            rt.update(|app, act| app.open_pane(act, Pane::SiteMap));
            settle(&mut rt);
        }

        // One that got into the report all the same is not drafted.
        rt.update(|app, act| {
            let report = app.sitemap.js.report.take().unwrap();
            let mut report = Rc::unwrap_or_clone(report);
            report.endpoints[0].path = "/f?k={{vault:env/api/key}}".to_string();
            app.sitemap.js.report = Some(Rc::new(report));
            choose(app, Item::Endpoint(0));
            send_to_repeater(app, act);
        });
        settle(&mut rt);
        rt.update(|app, act| app.open_pane(act, Pane::Repeater));
        settle(&mut rt);
        assert!(!names_handle(&format!("{:?}", rt.tree())));
    }

    /// A loopback server that answers one source map, and says when it was asked.
    fn map_server() -> (std::net::SocketAddr, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (asked, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0_u8; 4096];
                let n = sock.read(&mut buf).unwrap_or(0);
                let _ = asked.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = r#"{"version":3,"sources":["a.ts"],"sourcesContent":["fetch('/api/from-map')"]}"#;
                let _ = write!(
                    sock,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (addr, seen)
    }

    #[test]
    fn a_fetch_goes_on_as_the_only_one_while_another_host_is_looked_at() {
        use std::io::{Read as _, Write as _};
        // Answers only once told to.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        std::thread::spawn(move || {
            while let Ok((mut sock, _)) = listener.accept() {
                let _ = sock.read(&mut [0_u8; 4096]);
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = wait.recv();
                let body = r#"{"version":3,"sources":["a.ts"],"sourcesContent":["fetch('/api/from-map')"]}"#;
                let _ = write!(
                    sock,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let (_temp, mut rt) = workspace();
        record_on(
            rt.state(),
            &addr,
            "/app.js",
            "fetch('/api/here');\n//# sourceMappingURL=app.js.map\n",
        );
        show_first_host(&mut rt);
        settle(&mut rt);
        let origin = rt.state().sitemap.js.origin.clone();
        rt.update(|app, _| {
            app.inline = false;
            fetch(app);
        });
        let asked = || asked.load(std::sync::atomic::Ordering::SeqCst);
        drive(&mut rt, |_| asked() == 1);

        // Another host, and back.
        rt.update(|app, _| {
            let s = &mut app.sitemap.js;
            s.origin = Some("http://other.test".to_string());
            assert!(!s.is_fetching(), "the other host's button is free");
            open(app);
        });
        drive(&mut rt, |app| {
            app.sitemap.js.origin == origin && !app.sitemap.js.loading
        });
        assert!(rt.state().sitemap.js.is_fetching());
        rt.update(|app, _| fetch(app));
        settle(&mut rt);
        go.send(()).unwrap();
        drive(&mut rt, |app| {
            !app.sitemap.js.is_fetching() && !app.sitemap.js.loading
        });
        assert_eq!(asked(), 1, "asked for once");
        assert_eq!(paths(rt.state()), ["/api/from-map", "/api/here"]);
    }

    #[test]
    fn pressing_fetch_asks_for_the_map_and_reads_it() {
        let (addr, seen) = map_server();
        let (_temp, mut rt) = workspace();
        record_on(
            rt.state(),
            &addr.to_string(),
            "/app.js",
            "fetch('/api/here');\n//# sourceMappingURL=app.js.map\n",
        );
        show_first_host(&mut rt);
        settle(&mut rt);
        assert!(seen.try_recv().is_err(), "asked before the press");

        let button = rt.rect_of("sitemap-js-fetch").unwrap();
        let (x, y) = (button.x + button.w / 2.0, button.y + button.h / 2.0);
        rt.pointer_move(x, y);
        settle(&mut rt);
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        assert!(rt.state().sitemap.js.is_fetching());
        rt.frame();

        drive(&mut rt, |app| {
            !app.sitemap.js.is_fetching() && !app.sitemap.js.loading
        });
        assert!(seen.try_recv().unwrap().starts_with("GET /app.js.map "));
        assert_eq!(paths(rt.state()), ["/api/from-map", "/api/here"]);
        settle(&mut rt);
        assert!(rt.rect_of("sitemap-js-fetch").is_none());
    }
}

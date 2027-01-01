//! Target › Issues. Found: the workspace's findings and passive alerts, grouped by the issue
//! definition that raised them, each group with its hosts and count; a group lists its
//! instances, and each opens in Findings. Definitions: the catalogue of every issue Penta can
//! raise (`proxy::issue_defs`), searched and sorted, with each one's description,
//! remediation and references.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use domain::{EventKind, FindingRecord, PassiveAlertRecord, WorkspaceEvent};
use proxy::issue_defs::{self, IssueDef, IssueKind, Severity};
use weft::kit::Choice;
use weft::{Act, Align, Builtin, Cx, El, Role, ScrollState, col, el, list, row};

use crate::App;
use crate::host::Host;
use crate::panes::editor::pair::{self, Half, Pair, Which};
use crate::panes::history::HistoryDetail;
use crate::panes::refresh::{Due, Refresh};
use crate::panes::{Pane, findings};
use ui::{self, FadeScroll, Kind, RailRow, Tokens, grid, space};

const TOOLBAR: &str = "issues-toolbar";
const MODES: [&str; 2] = ["issues.mode.found", "issues.mode.definitions"];
const SORT_PANEL_W: f32 = 280.0;
const DETAIL_SPLIT: &str = "issues-detail-split";
const EVIDENCE_SPLIT: &str = "issues-evidence-split";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Found,
    Definitions,
}

/// What the definitions table is sorted by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SortKey {
    Name,
    #[default]
    Severity,
    Kind,
    Id,
}

impl SortKey {
    const ALL: [SortKey; 4] = [SortKey::Name, SortKey::Severity, SortKey::Kind, SortKey::Id];

    fn label_key(self) -> &'static str {
        match self {
            SortKey::Name => "ui.name",
            SortKey::Severity => "issues.typical_severity",
            SortKey::Kind => "ui.type",
            SortKey::Id => "issues.id",
        }
    }

    /// The two orders, the natural one first: highest severity first, else A to Z.
    fn orders(self) -> [&'static str; 2] {
        match self {
            SortKey::Severity => ["issues.sort.highest", "issues.sort.lowest"],
            _ => ["issues.sort.a_z", "issues.sort.z_a"],
        }
    }
}

/// Where an instance lives in Findings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Finding(String),
    Alert(i64),
}

/// One finding or passive alert, under the id of the definition that raised it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raised {
    /// The rule id (`issue_defs` id) or, for a finding no rule raised, its class or title.
    pub key: String,
    pub source: Source,
    pub title: String,
    pub severity: Option<Severity>,
    /// `host:port` as recorded; empty when unknown.
    pub host: String,
    pub path: String,
    /// What the rule saw (an alert) or the finding's summary.
    pub evidence: String,
    /// The exchange it was seen in.
    pub traffic_id: Option<i64>,
    pub created_at_ms: i64,
}

/// The raised issues of a workspace: every finding, and each passive alert not yet promoted
/// to one (a promoted alert is its finding).
pub(crate) fn raised_of(
    findings: Vec<FindingRecord>,
    alerts: Vec<PassiveAlertRecord>,
) -> Vec<Raised> {
    let mut out: Vec<Raised> = findings
        .into_iter()
        .map(|f| {
            let class = f.vuln_class.trim();
            Raised {
                key: if class.is_empty() {
                    f.title.clone()
                } else {
                    class.to_string()
                },
                severity: Severity::parse(&f.severity),
                host: f
                    .asset_id
                    .as_deref()
                    .map(|a| a.strip_prefix("origin:").unwrap_or(a).to_string())
                    .unwrap_or_default(),
                path: String::new(),
                evidence: f.summary,
                traffic_id: f.traffic_id,
                title: f.title,
                source: Source::Finding(f.id),
                created_at_ms: f.created_at_ms,
            }
        })
        .collect();
    out.extend(
        alerts
            .into_iter()
            .filter(|a| a.promoted_finding_id.is_none())
            .map(|a| Raised {
                severity: Severity::parse(&a.severity),
                key: a.rule_id,
                source: Source::Alert(a.id),
                title: a.title,
                host: a.host,
                path: a.path,
                evidence: a.evidence,
                traffic_id: a.traffic_id,
                created_at_ms: a.created_at_ms,
            }),
    );
    out
}

/// The issues of one definition (or one undefined key) and where they were raised.
#[derive(Clone, Debug)]
pub struct IssueGroup {
    pub key: String,
    pub def: Option<&'static IssueDef>,
    pub name: String,
    /// The highest severity raised.
    pub severity: Option<Severity>,
    /// How many distinct hosts the instances were raised on.
    pub hosts: usize,
    /// Places in the raised issues, newest first.
    pub instances: Vec<usize>,
}

fn contains(hay: &str, needle: &str) -> bool {
    hay.to_ascii_lowercase().contains(needle)
}

/// The host name of a recorded `host:port` (or `[v6]:port`, or a bare name), lower-cased.
pub(crate) fn hostname_of(host: &str) -> String {
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => match host.rsplit_once(':') {
            Some((h, port)) if port.parse::<u16>().is_ok() => h,
            _ => host,
        },
    };
    name.to_ascii_lowercase()
}

/// How many raised issues each host name has: the set Issues › Found shows for a host, so a
/// count beside a host and that host's list agree. An issue with no host counts nowhere.
pub(crate) fn count_by_host(raised: &[Raised]) -> HashMap<String, usize> {
    let mut out: HashMap<String, usize> = HashMap::new();
    for r in raised.iter().filter(|r| !r.host.is_empty()) {
        *out.entry(hostname_of(&r.host)).or_default() += 1;
    }
    out
}

/// `raised` grouped by key, keeping the instances raised on host name `host` (exactly, when
/// given) that `query` matches (its host, path, title, rule id or definition name; case does
/// not matter). Highest severity first, then the most raised, then by name.
fn group(raised: &[Raised], host: Option<&str>, query: &str) -> Vec<IssueGroup> {
    let q = query.trim().to_ascii_lowercase();
    let mut groups: Vec<IssueGroup> = Vec::new();
    let mut at: HashMap<&str, usize> = HashMap::new();
    for (place, r) in raised.iter().enumerate() {
        if host.is_some_and(|h| r.host.is_empty() || hostname_of(&r.host) != h) {
            continue;
        }
        let def = issue_defs::find(&r.key);
        let name = def.map_or(r.title.as_str(), |d| d.name);
        if !q.is_empty()
            && ![r.host.as_str(), &r.path, &r.title, &r.key, name]
                .iter()
                .any(|s| contains(s, &q))
        {
            continue;
        }
        let i = *at.entry(r.key.as_str()).or_insert_with(|| {
            groups.push(IssueGroup {
                key: r.key.clone(),
                def,
                name: name.to_string(),
                severity: None,
                hosts: 0,
                instances: Vec::new(),
            });
            groups.len() - 1
        });
        let g = &mut groups[i];
        g.severity = g.severity.max(r.severity);
        g.instances.push(place);
    }
    for g in &mut groups {
        g.instances
            .sort_by_key(|&i| Reverse(raised[i].created_at_ms));
        g.hosts = g
            .instances
            .iter()
            .map(|&i| raised[i].host.as_str())
            .filter(|h| !h.is_empty())
            .collect::<HashSet<_>>()
            .len();
    }
    groups.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.instances.len().cmp(&a.instances.len()))
            .then_with(|| a.name.cmp(&b.name))
    });
    groups
}

/// The highest severity raised under each key.
fn highest_raised(raised: &[Raised]) -> HashMap<String, Severity> {
    let mut out: HashMap<String, Severity> = HashMap::new();
    for r in raised {
        if let Some(sev) = r.severity {
            let e = out.entry(r.key.clone()).or_insert(sev);
            *e = (*e).max(sev);
        }
    }
    out
}

/// A definition's typical severity: the highest raised in this workspace, else its own.
/// The flag says whether the workspace decided it.
fn typical(def: &IssueDef, highest: &HashMap<String, Severity>) -> (Severity, bool) {
    highest
        .get(def.id)
        .map_or((def.typical_severity, false), |s| (*s, true))
}

/// The definitions `query` matches (name, id, type or description), sorted.
fn definitions(
    query: &str,
    sort: SortKey,
    reversed: bool,
    highest: &HashMap<String, Severity>,
) -> Vec<&'static IssueDef> {
    let q = query.trim().to_ascii_lowercase();
    let mut defs: Vec<&'static IssueDef> = issue_defs::catalog()
        .iter()
        .filter(|d| {
            q.is_empty()
                || [d.name, d.id, d.kind.label(), d.description]
                    .iter()
                    .any(|s| contains(s, &q))
        })
        .collect();
    let by_name = |a: &IssueDef, b: &IssueDef| a.name.cmp(b.name).then(a.id.cmp(b.id));
    defs.sort_by(|a, b| {
        let natural = match sort {
            SortKey::Name => by_name(a, b),
            SortKey::Severity => typical(b, highest)
                .0
                .cmp(&typical(a, highest).0)
                .then_with(|| by_name(a, b)),
            SortKey::Kind => a
                .kind
                .label()
                .cmp(b.kind.label())
                .then_with(|| by_name(a, b)),
            SortKey::Id => a.id.cmp(b.id),
        };
        if reversed { natural.reverse() } else { natural }
    });
    defs
}

/// The severity in English: what names its elements, its tone and its shut group.
fn severity_words(sev: Option<Severity>) -> &'static str {
    sev.map_or("Unrated", Severity::label)
}

/// The severity as the window says it.
fn severity_said<'c>(cx: &'c Cx, sev: Option<Severity>) -> &'c str {
    cx.text(sev.map_or("issues.unrated", |s| {
        findings::words::severity_key(s.label())
    }))
}

fn kind_said<'c>(cx: &'c Cx, kind: IssueKind) -> &'c str {
    cx.text(match kind {
        IssueKind::Passive => "issues.kind.passive",
        IssueKind::Active => "issues.kind.active",
    })
}

// ---- Host --------------------------------------------------------------------------------

impl Host {
    /// Read the workspace's findings and passive alerts as raised issues.
    pub fn issues_load(
        &self,
    ) -> impl Future<Output = Result<Vec<Raised>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let findings = store.list_findings().map_err(|e| e.to_string())?;
                let alerts = store.all_passive_alerts().map_err(|e| e.to_string())?;
                Ok(raised_of(findings, alerts))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

// ---- State -------------------------------------------------------------------------------

#[derive(Default)]
pub struct State {
    mode: Mode,
    raised: Vec<Raised>,
    /// Moves whenever `raised` is read again.
    rev: u64,
    /// The groups of `raised` for the host and search they were made for, kept until one
    /// changes.
    groups: RefCell<Option<(u64, Rc<Vec<IssueGroup>>)>>,
    loaded: bool,
    loading: bool,
    pending_reload: bool,
    pub(crate) refresh: Refresh,
    error: Option<String>,
    found_query: String,
    /// Found shows only the issues raised on this host name (Site map's host badge).
    host: Option<String>,
    chosen_group: Option<String>,
    def_query: String,
    sort: SortKey,
    /// The order is flipped from the sort's natural one.
    reversed: bool,
    sort_open: bool,
    chosen_def: Option<&'static str>,
    /// The severity groups shut in the rail, by their words.
    shut: HashSet<&'static str>,
    /// The instance whose evidence shows: its place in `raised`.
    chosen_instance: Option<usize>,
    /// The chosen instance's exchange, read from History.
    detail: Option<HistoryDetail>,
    detail_rev: u64,
    detail_error: Option<String>,
    /// The exchange asked for.
    asked: Option<i64>,
    pair: pair::State,
    rail: ui::SplitState,
    splits: ui::Splits,
}

impl State {
    /// The groups Found lists: made again only when the issues, the host or the search change.
    fn groups(&self) -> Rc<Vec<IssueGroup>> {
        let stamp = ui::listing::stamp((self.rev, &self.host, &self.found_query));
        if let Some((held, groups)) = &*self.groups.borrow()
            && *held == stamp
        {
            return Rc::clone(groups);
        }
        let groups = Rc::new(group(&self.raised, self.host.as_deref(), &self.found_query));
        *self.groups.borrow_mut() = Some((stamp, Rc::clone(&groups)));
        groups
    }
}

pub fn opened(app: &mut App, _act: &mut Act) {
    pair::load_wrap(app, |s| &mut s.issues.pair);
    if !app.issues.loaded && !app.issues.loading {
        reload(app);
    } else if app.issues.refresh.opened() {
        read_again(app);
    }
}

fn reload(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.issues.loading = true;
    app.issues.refresh.started();
    app.spawn(host.issues_load(), |app, _, result| {
        let s = &mut app.issues;
        s.loading = false;
        s.loaded = true;
        match result {
            Ok(raised) => {
                s.raised = raised;
                s.rev += 1;
                s.chosen_instance = None;
                s.asked = None;
                s.detail = None;
                s.error = None;
            }
            Err(e) => {
                s.error = Some(e);
                app.read_failed();
            }
        }
        read_exchange(app);
        if std::mem::take(&mut app.issues.pending_reload) {
            on_lag(app);
        }
    });
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if matches!(
        ev.kind,
        EventKind::FindingCandidate
            | EventKind::FindingVerified
            | EventKind::TrafficExchangeCaptured
            | EventKind::SecretLeakDetected
    ) {
        on_lag(app);
    }
}

/// What an event that outdates the issues does: read it again at once, a little later, or when
/// it is next on screen (`panes::refresh`).
pub fn on_lag(app: &mut App) {
    if !app.issues.loaded {
        return;
    }
    match app.issues.refresh.outdated(app.pane_visible(Pane::Issues)) {
        Due::Now => read_again(app),
        Due::Later(wait) => app.later(wait, |app, _| read_again(app)),
        Due::Never => {}
    }
}

fn read_again(app: &mut App) {
    if app.issues.loading {
        app.issues.pending_reload = true;
    } else {
        reload(app);
    }
}

/// Open Issues › Found showing the issues raised on host name `hostname` exactly (Site map's
/// host badge).
pub fn show_host(app: &mut App, act: &mut Act, hostname: &str) {
    let s = &mut app.issues;
    s.mode = Mode::Found;
    s.host = Some(hostname.to_ascii_lowercase());
    s.found_query.clear();
    s.chosen_group = None;
    s.chosen_instance = None;
    app.open_pane(act, Pane::Issues);
}

fn open_instance(app: &mut App, act: &mut Act, source: &Source) {
    match source {
        Source::Finding(id) => findings::show_finding(app, act, id),
        Source::Alert(id) => findings::show_passive_alert(app, act, *id),
    }
}

/// Definitions, with `id` chosen and found by the search.
fn show_definition(app: &mut App, id: &'static str) {
    let s = &mut app.issues;
    s.mode = Mode::Definitions;
    s.chosen_def = Some(id);
    s.def_query.clear();
}

// ---- The pane ----------------------------------------------------------------------------

/// The island header's tools: search, how many, the definitions' sort and reading again.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let s = &app.issues;
    let tk = Tokens::of(cx.theme());
    let modes = MODES.map(|k| cx.text(k));
    let mode = ui::segmented("issues-mode", cx.text("issues.show"), modes)
        .chrome()
        .selected(Some(s.mode as usize))
        .on_select(|app: &mut App, _, i| {
            app.issues.mode = if i == 1 {
                Mode::Definitions
            } else {
                Mode::Found
            };
            app.issues.sort_open = false;
        })
        .build(cx);
    let mode_w = modes
        .iter()
        .map(|m| ui::text_w(tk.text.label.size, m) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + 2.0 * space::XXS;
    let mut out = ui::header_tools(TOOLBAR).control(mode, mode_w);
    match s.mode {
        Mode::Found if !s.raised.is_empty() => {
            let groups = s.groups();
            let n: usize = groups.iter().map(|g| g.instances.len()).sum();
            out = out
                .search(
                    "issues-search",
                    cx.text("issues.search.found"),
                    &s.found_query,
                    |app: &mut App, v| {
                        app.issues.found_query = v;
                        app.issues.chosen_group = None;
                        app.issues.chosen_instance = None;
                    },
                )
                .count(cx.plural("issues.instances.count", n as f64, &[("count", &n)]));
        }
        Mode::Found => {}
        Mode::Definitions => {
            out = out
                .search(
                    "issues-search",
                    cx.text("issues.search.definitions"),
                    &s.def_query,
                    |app: &mut App, v| app.issues.def_query = v,
                )
                .count({
                    let n =
                        definitions(&s.def_query, s.sort, s.reversed, &highest_raised(&s.raised))
                            .len();
                    cx.plural("issues.definitions.count", n as f64, &[("count", &n)])
                })
                .table_settings(
                    "issues-sort",
                    |app: &mut App, on| app.issues.sort_open = on,
                    s.sort_open.then(|| sort_panel(app, cx)),
                );
        }
    }
    out.tool(
        "issues-reload",
        cx.text("ui.refresh"),
        Builtin::Refresh,
        s.loading || app.host.is_none(),
        |app: &mut App, _| app.refreshing(reload),
    )
}

fn sort_panel(app: &App, cx: &Cx) -> El<App> {
    let s = &app.issues;
    let by = ui::radio_group(
        "issues-sort-by",
        cx.text("issues.sort.by"),
        SortKey::ALL.map(|k| Choice::new(cx.text(k.label_key()))),
    )
    .selected(SortKey::ALL.iter().position(|k| *k == s.sort))
    .on_select(|app: &mut App, _, i| {
        if let Some(&k) = SortKey::ALL.get(i) {
            app.issues.sort = k;
            app.issues.reversed = false;
        }
    })
    .build(cx);
    let order = ui::segmented(
        "issues-sort-order",
        cx.text("issues.sort.order"),
        s.sort.orders().map(|k| cx.text(k)),
    )
    .selected(Some(usize::from(s.reversed)))
    .on_select(|app: &mut App, _, i| app.issues.reversed = i == 1)
    .build(cx);
    ui::popover_panel(
        "issues-sort-panel",
        "issues-sort",
        cx.text("issues.sort.title"),
    )
    .width(SORT_PANEL_W)
    .child(
        col()
            .w_full()
            .gap(space::MD)
            .child(by)
            .child(ui::text::label(cx.theme(), cx.text("issues.sort.order")))
            .child(order),
    )
    .on_reset(
        s.sort != SortKey::default() || s.reversed,
        |app: &mut App, _| {
            app.issues.sort = SortKey::default();
            app.issues.reversed = false;
        },
    )
    .on_close(|app: &mut App, _| app.issues.sort_open = false)
    .build(cx)
}

const INSTANCE_NCOLS: usize = 4;

fn instance_cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; INSTANCE_NCOLS] {
    [
        grid::Col::text(cx.text("issues.col.severity"), 88.0),
        grid::Col::text(cx.text("ui.host"), 128.0),
        grid::Col::fill(cx.text("issues.where"), 96.0),
        grid::Col::text(cx.text("ui.kind"), 104.0).drops(1),
    ]
}

/// The severity groups of the rail, highest first; `None` is a finding with no rating.
const SEVERITIES: [Option<Severity>; 6] = [
    Some(Severity::Critical),
    Some(Severity::High),
    Some(Severity::Medium),
    Some(Severity::Low),
    Some(Severity::Info),
    None,
];

fn severity_tag(cx: &Cx, sev: Option<Severity>) -> El<App> {
    ui::tag(
        cx,
        severity_said(cx, sev),
        ui::tool::severity_tone(severity_words(sev)),
    )
}

/// The rows of one severity: its heading, which shuts it, then `rows` while it is open.
fn severity_group(
    app: &App,
    cx: &Cx,
    sev: Option<Severity>,
    count: usize,
    out: &mut Vec<RailRow<App>>,
    rows: impl Iterator<Item = RailRow<App>>,
) {
    let words = severity_words(sev);
    let open = !app.issues.shut.contains(words);
    out.push(
        ui::rail_row(format!("issues-severity-{words}"), severity_said(cx, sev))
            .expanded(open)
            .trail(ui::text::label(cx.theme(), count.to_string()))
            .on_press(move |app: &mut App, _| {
                if !app.issues.shut.remove(words) {
                    app.issues.shut.insert(words);
                }
            }),
    );
    if open {
        out.extend(rows.map(|r| r.level(1)));
    }
}

/// The two columns: the rail, under `head` when there is one, and the chosen one.
fn master(
    app: &App,
    cx: &Cx,
    head: Option<El<App>>,
    list: El<App>,
    detail: impl FnOnce((f32, f32)) -> El<App>,
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let head = head.map(|head| {
        row()
            .key("issues-rail-head")
            .w_full()
            .shrink(0.0)
            .h(tk.bar_h)
            .pad_edges(weft::Edges {
                top: 0.0,
                right: space::SM,
                bottom: 0.0,
                left: tk.inset,
            })
            .align(Align::Center)
            .child(head)
    });
    let rail = col().w_full().h_full().children(head).child(list);
    let split = ui::master_detail(
        "issues-master",
        cx.text("issues.resize_master"),
        &app.issues.rail,
        app.body_box(cx, Pane::Issues),
    );
    let size = split.layout().second;
    split.build(cx, rail, detail(size), |app: &mut App| &mut app.issues.rail)
}

fn found(app: &App, cx: &Cx) -> El<App> {
    let s = &app.issues;
    let groups = s.groups();
    if s.raised.is_empty() {
        return ui::empty_state(
            cx,
            "issues-found-empty",
            cx.text("issues.none_found"),
            Some(cx.text("issues.none_found_hint")),
            None,
        );
    }
    let host = s.host.as_ref().map(|h| {
        let words = cx.format("issues.host_chip", &[("host", h)]);
        ui::button(cx, "issues-host-chip", &words, Kind::Ghost)
            .icon(Builtin::Close)
            .on_press(|app: &mut App, _| {
                app.issues.host = None;
                app.issues.chosen_group = None;
            })
            .build(cx)
            .tooltip(cx.text("issues.every_host"))
    });
    if groups.is_empty() {
        return master(app, cx, host, el(), |_| {
            ui::empty_scene(
                cx,
                "issues-found-none",
                ui::Art::NoResults,
                cx.text("issues.no_match"),
                Some(cx.text("issues.no_match_hint")),
                Some(
                    ui::button(
                        cx,
                        "issues-found-clear",
                        cx.text("issues.every_issue"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| {
                        app.issues.found_query.clear();
                        app.issues.host = None;
                    })
                    .build(cx),
                ),
            )
        });
    }
    let chosen = s
        .chosen_group
        .as_deref()
        .and_then(|k| groups.iter().position(|g| g.key == k))
        .unwrap_or(0);
    let mut rows = Vec::new();
    for sev in SEVERITIES {
        let of: Vec<usize> = (0..groups.len())
            .filter(|&i| groups[i].severity == sev)
            .collect();
        if of.is_empty() {
            continue;
        }
        severity_group(
            app,
            cx,
            sev,
            of.len(),
            &mut rows,
            of.iter().map(|&i| {
                let g = &groups[i];
                let key = g.key.clone();
                ui::rail_row(format!("issues-group-{i}"), g.name.clone())
                    .detail(cx.plural("issues.hosts.count", g.hosts as f64, &[("count", &g.hosts)]))
                    .trail(ui::text::label(cx.theme(), g.instances.len().to_string()))
                    .selected(i == chosen)
                    .on_press(move |app: &mut App, _| {
                        app.issues.chosen_group = Some(key.clone());
                        app.issues.chosen_instance = None;
                        read_exchange(app);
                    })
            }),
        );
    }
    let list = ui::rail_list(cx, "issues-groups", cx.text("issues.by_severity"), rows);
    master(app, cx, host, list, |size| {
        group_detail(app, cx, &groups, chosen, size)
    })
}

/// The instance of group `g` whose evidence shows: the chosen one, else the newest.
fn chosen_instance(s: &State, g: &IssueGroup) -> Option<usize> {
    s.chosen_instance
        .filter(|p| g.instances.contains(p))
        .or_else(|| g.instances.first().copied())
}

fn choose_instance(app: &mut App, place: usize) {
    app.issues.chosen_instance = Some(place);
    read_exchange(app);
}

/// Read the exchange of the instance on show, once.
fn read_exchange(app: &mut App) {
    let groups = app.issues.groups();
    let Some(g) = app
        .issues
        .chosen_group
        .as_deref()
        .and_then(|k| groups.iter().find(|g| g.key == k))
        .or_else(|| groups.first())
    else {
        return;
    };
    let wanted = chosen_instance(&app.issues, g)
        .and_then(|p| app.issues.raised.get(p))
        .and_then(|r| r.traffic_id);
    if wanted == app.issues.asked {
        return;
    }
    app.issues.asked = wanted;
    app.issues.detail = None;
    app.issues.detail_error = None;
    let (Some(host), Some(id)) = (app.host.clone(), wanted) else {
        return;
    };
    app.spawn(host.history_detail(id), move |app, _, result| {
        if app.issues.asked != Some(id) {
            return;
        }
        match result {
            Ok(detail) => {
                app.issues.detail_rev += 1;
                app.issues.detail = Some(detail);
            }
            Err(e) => {
                app.issues.detail_error = Some(e);
                app.read_failed();
            }
        }
    });
}

/// A titled paragraph.
fn paragraph(cx: &Cx, key: &str, title: &str, words: &str) -> El<App> {
    let t = cx.theme();
    col()
        .key(key)
        .w_full()
        .gap(space::XS)
        .child(ui::text::body_strong(t, title))
        .child(ui::text::body(t, words).w_full().max_lines(40))
}

/// A CWE number that opens its page.
fn cwe_link(cx: &Cx, key: &str, def: &IssueDef) -> Option<El<App>> {
    let (cwe, url) = (def.cwe?, def.cwe_url()?);
    Some(link(cx, key, format!("CWE-{cwe}"), url))
}

fn link(cx: &Cx, key: &str, words: String, url: String) -> El<App> {
    let t = cx.theme();
    ui::text::data(t, words)
        .key(key)
        .color(t.colors.accent)
        .role(weft::Role::Link)
        .cursor(weft::Cursor::Pointer)
        .tooltip(url.clone())
        .max_lines(2)
        .on_press_with(move |_: &mut App, act| act.open_url(url.clone()))
}

/// What the issue is and how to fix it, over where it was seen and what was seen there.
fn group_detail(
    app: &App,
    cx: &Cx,
    groups: &Rc<Vec<IssueGroup>>,
    at: usize,
    (width, height): (f32, f32),
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.issues;
    let g = &groups[at];
    let place = chosen_instance(s, g);
    let chosen = place.and_then(|p| s.raised.get(p));
    let mut meta = row()
        .key("issues-group-head")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(severity_tag(cx, g.severity));
    if let Some(def) = g.def {
        meta = meta
            .child(ui::text::label(t, kind_said(cx, def.kind)))
            .children(cwe_link(cx, "issues-group-cwe", def));
    }
    meta = meta.child(
        ui::text::data_muted(t, g.key.clone())
            .min_w(0.0)
            .shrink(1.0),
    );
    let mut about = col().w_full().gap(tk.block).child(meta);
    let summary = chosen.map_or("", |r| r.evidence.as_str());
    match g.def {
        Some(def) => {
            about = about
                .child(paragraph(
                    cx,
                    "issues-group-what",
                    cx.text("issues.what"),
                    def.description,
                ))
                .child(paragraph(
                    cx,
                    "issues-group-fix",
                    cx.text("issues.fix"),
                    def.remediation,
                ));
        }
        None if !summary.is_empty() => {
            about = about.child(paragraph(
                cx,
                "issues-group-what",
                cx.text("issues.what"),
                summary,
            ));
        }
        None => {}
    }
    let about = col()
        .w_full()
        .h_full()
        .fade_scroll_y(cx, "issues-about-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, space::SM)
        .child(about);

    let open_definition = g.def.map(|def| {
        let id = def.id;
        ui::button(
            cx,
            "issues-group-definition",
            cx.text("issues.definition"),
            Kind::Ghost,
        )
        .on_press(move |app: &mut App, _| show_definition(app, id))
        .build(cx)
    });
    let open_finding = chosen.map(|r| {
        let source = r.source.clone();
        ui::button(
            cx,
            "issues-open-finding",
            cx.text("issues.open_findings"),
            Kind::Ghost,
        )
        .on_press(move |app: &mut App, act| open_instance(app, act, &source))
        .build(cx)
    });
    let head = ui::part::title_strip(
        t,
        "issues-where-strip",
        Some(cx.text("issues.where")),
        Some(&g.instances.len().to_string()),
        None,
        open_definition.into_iter().chain(open_finding),
    );
    // What a rule saw, under the list: a finding's summary already reads as What.
    let seen = (g.def.is_some() && !summary.is_empty()).then(|| {
        col()
            .key("issues-evidence-words")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .child(
                ui::text::data(t, summary)
                    .w_full()
                    .max_lines(3)
                    .tooltip(summary),
            )
    });
    let where_part = col()
        .w_full()
        .h_full()
        .child(head)
        .child(instances(cx, Rc::clone(groups), at, width).grow(1.0).h(0.0))
        .children(seen);

    let below_h = height - tk.bar_h;
    let exchange = chosen.and_then(|r| r.traffic_id);
    let top = s.splits.get(DETAIL_SPLIT);
    let top = ui::split(
        DETAIL_SPLIT,
        cx.text("issues.resize_about"),
        &top,
        (width, below_h),
    )
    .axis(ui::Axis::Vertical)
    .initial(if exchange.is_some() { 0.3 } else { 0.45 })
    .bounds(0.15, 0.7);
    let lower_h = top.layout().second.1;
    let lower = match exchange {
        Some(id) => {
            let state = s.splits.get(EVIDENCE_SPLIT);
            ui::split(
                EVIDENCE_SPLIT,
                cx.text("issues.resize_evidence"),
                &state,
                (width, lower_h),
            )
            .axis(ui::Axis::Vertical)
            .initial(0.4)
            .bounds(0.2, 0.8)
            .build(cx, where_part, evidence(app, cx, id, width), |app| {
                app.issues.splits.at(EVIDENCE_SPLIT)
            })
            .w_full()
            .h_full()
        }
        None => where_part,
    };
    let body = top
        .build(cx, about, lower, |app: &mut App| {
            app.issues.splits.at(DETAIL_SPLIT)
        })
        .w_full()
        .grow(1.0)
        .h(0.0);
    col()
        .key("issues-found-detail")
        .w_full()
        .h_full()
        .child(ui::part::heading_bar(
            t,
            "issues-found-detail-head",
            &g.name,
            Vec::<El<App>>::new(),
        ))
        .child(body)
}

/// The exchange an instance was seen in, as every viewer shows one.
fn evidence(app: &App, cx: &Cx, id: i64, width: f32) -> El<App> {
    let s = &app.issues;
    let shown = s.detail.as_ref().filter(|d| d.detail.record.id == id);
    let failed = s
        .detail_error
        .as_ref()
        .map(|e| cx.format("issues.exchange_failed", &[("error", e)]));
    let half = |which: Which| {
        let words = match (&failed, which) {
            (Some(f), _) => f.as_str(),
            (None, Which::Request) => cx.text("issues.reading_request"),
            (None, Which::Response) if shown.is_some() => cx.text("issues.no_response"),
            (None, Which::Response) => cx.text("issues.reading_response"),
        };
        match shown {
            Some(d) => Half::read(&d.view, which, s.detail_rev, words),
            None => Half::empty(words),
        }
    };
    Pair::new("issues", &s.pair, |app| &mut app.issues.pair)
        .width(width)
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(app, cx)
}

/// The instances of group `at`: a virtual grid, so a group of thousands builds the rows in
/// sight only. A row chosen shows its evidence.
fn instances(cx: &Cx, groups: Rc<Vec<IssueGroup>>, at: usize, width: f32) -> El<App> {
    const KEY: &str = "issues-instances";
    let ink = grid::Ink::of(cx.theme());
    let row_h = ink.row_h;
    let count = groups[at].instances.len();
    let keys = Rc::clone(&groups);
    let grid = list(
        KEY,
        count + 1,
        move |i| match i.checked_sub(1).and_then(|r| keys[at].instances.get(r)) {
            Some(place) => format!("issues-instance-{place}"),
            None => format!("{KEY}:head"),
        },
        move |app: &App, cx: &Cx, row| {
            let ink = grid::Ink::of(cx.theme());
            let cols = instance_cols(cx);
            let table = grid::Table::new(&ink, &cols).fit(width);
            let Some(r) = row.checked_sub(1) else {
                return table.head();
            };
            match groups[at]
                .instances
                .get(r)
                .and_then(|&place| app.issues.raised.get(place))
            {
                Some(r) => {
                    let place = groups[at].instances[row - 1];
                    let chosen = chosen_instance(&app.issues, &groups[at]) == Some(place);
                    instance_row(&table, &ink, r, place, chosen, cx)
                }
                None => el(),
            }
        },
    )
    .role(Role::Grid)
    .label(cx.text("issues.instances"))
    .a11y_grid(count + 1, INSTANCE_NCOLS)
    .estimate(move |_| row_h)
    .sticky_header_rows(1, |_| 0)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        if !ui::track(KEY, &st) {
            a.view_unchanged();
        }
    });
    col().w_full().h_full().child(grid).children(ui::fades_over(
        cx,
        KEY,
        ui::Surface::Island,
        row_h,
    ))
}

fn instance_row(
    table: &grid::Table<'_>,
    ink: &grid::Ink,
    r: &Raised,
    place: usize,
    chosen: bool,
    cx: &Cx,
) -> El<App> {
    let at = if r.path.is_empty() {
        r.title.clone()
    } else {
        r.path.clone()
    };
    let host = if r.host.is_empty() {
        cx.text("issues.no_host").to_string()
    } else {
        r.host.clone()
    };
    table
        .row(
            chosen,
            vec![
                Some(severity_tag(cx, r.severity)),
                Some(grid::mono(ink, host, ink.body)),
                Some(grid::mono(ink, at, ink.body)),
                Some(grid::words(
                    ink,
                    match r.source {
                        Source::Finding(_) => cx.text("issues.source.finding"),
                        Source::Alert(_) => cx.text("issues.source.alert"),
                    },
                    ink.muted,
                )),
            ],
        )
        .cursor(weft::Cursor::Pointer)
        .on_press(move |app: &mut App| choose_instance(app, place))
}

fn definitions_view(app: &App, cx: &Cx) -> El<App> {
    let s = &app.issues;
    let highest = highest_raised(&s.raised);
    let defs = definitions(&s.def_query, s.sort, s.reversed, &highest);
    if defs.is_empty() {
        return ui::empty_scene(
            cx,
            "issues-defs-none",
            ui::Art::NoResults,
            cx.text("issues.defs.no_match"),
            Some(cx.text("issues.defs.no_match_hint")),
            Some(
                ui::button(
                    cx,
                    "issues-defs-clear",
                    cx.text("issues.defs.clear"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.issues.def_query.clear())
                .build(cx),
            ),
        );
    }
    let chosen = s
        .chosen_def
        .and_then(|id| defs.iter().copied().find(|d| d.id == id))
        .unwrap_or(defs[0]);
    let row_of = |d: &'static IssueDef, tag: bool| {
        let id = d.id;
        let row = ui::rail_row(format!("issues-def-{id}"), d.name)
            .detail(format!("{}, {id}", kind_said(cx, d.kind)))
            .selected(d.id == chosen.id)
            .on_press(move |app: &mut App, _| app.issues.chosen_def = Some(id));
        if tag {
            row.trail(severity_tag(cx, Some(typical(d, &highest).0)))
        } else {
            row
        }
    };
    let mut rows = Vec::new();
    // Sorted by severity the rail is grouped by it; any other order is one flat list.
    if s.sort == SortKey::Severity {
        let mut groups = SEVERITIES;
        if s.reversed {
            groups.reverse();
        }
        for sev in groups {
            let of: Vec<&'static IssueDef> = defs
                .iter()
                .copied()
                .filter(|d| Some(typical(d, &highest).0) == sev)
                .collect();
            if !of.is_empty() {
                severity_group(
                    app,
                    cx,
                    sev,
                    of.len(),
                    &mut rows,
                    of.iter().map(|d| row_of(d, false)),
                );
            }
        }
    } else {
        rows.extend(defs.iter().map(|d| row_of(d, true)));
    }
    let list = ui::rail_list(cx, "issues-defs", cx.text("issues.defs.list"), rows);
    master(app, cx, None, list, |_| {
        definition_detail(cx, chosen, typical(chosen, &highest))
    })
}

fn definition_detail(cx: &Cx, def: &'static IssueDef, typical: (Severity, bool)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (sev, raised) = typical;
    let fact = |key: &str, label: &str, value: El<App>| {
        row()
            .key(key)
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(ui::text::label(t, label).w(128.0).shrink(0.0))
            .child(value.min_w(0.0).shrink(1.0))
    };
    let mut body = col()
        .w_full()
        .gap(tk.block)
        .child(fact(
            "issues-def-severity",
            cx.text("issues.typical_severity"),
            row()
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    severity_said(cx, Some(sev)),
                    ui::tool::severity_tone(sev.label()),
                ))
                .child(ui::text::caption(
                    t,
                    if raised {
                        cx.text("issues.raised_here")
                    } else {
                        cx.text("issues.not_raised_here")
                    },
                )),
        ))
        .child(fact(
            "issues-def-type",
            cx.text("ui.type"),
            ui::text::body(t, kind_said(cx, def.kind)),
        ))
        .child(fact(
            "issues-def-id",
            cx.text("issues.id"),
            ui::text::data(t, def.id),
        ));
    if let Some(cwe) = cwe_link(cx, "issues-def-cwe-link", def) {
        body = body.child(fact("issues-def-cwe", cx.text("issues.weakness"), cwe));
    }
    body = body
        .child(paragraph(
            cx,
            "issues-def-description",
            cx.text("issues.what"),
            def.description,
        ))
        .child(paragraph(
            cx,
            "issues-def-remediation",
            cx.text("issues.fix"),
            def.remediation,
        ));
    if !def.references.is_empty() {
        let mut refs = col()
            .key("issues-def-references")
            .w_full()
            .gap(space::XS)
            .child(ui::text::body_strong(t, cx.text("issues.references")));
        for (i, url) in def.references.iter().enumerate() {
            refs = refs.child(link(
                cx,
                &format!("issues-def-ref-{i}"),
                (*url).to_string(),
                (*url).to_string(),
            ));
        }
        body = body.child(refs);
    }
    col()
        .key("issues-def-detail")
        .w_full()
        .h_full()
        .child(ui::part::heading_bar(
            t,
            "issues-def-head",
            def.name,
            Vec::<El<App>>::new(),
        ))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "issues-def-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, space::LG)
                .child(body),
        )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let s = &app.issues;
    let body = match s.mode {
        Mode::Definitions => definitions_view(app, cx),
        Mode::Found if app.host.is_none() => ui::empty_state(
            cx,
            "issues-no-workspace",
            cx.text("ui.no_workspace"),
            Some(cx.text("issues.open_workspace")),
            None,
        ),
        Mode::Found if !s.loaded => {
            ui::loading_state(cx, "issues-loading", cx.text("issues.loading"))
        }
        Mode::Found => match &s.error {
            Some(e) => ui::error_state(
                cx,
                "issues-error",
                &cx.format("issues.read_failed", &[("error", e)]),
                |app: &mut App, _| app.refreshing(reload),
            ),
            None => found(app, cx),
        },
    };
    col().key("issues-pane").w_full().h_full().child(body)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn finding(id: &str, class: &str, sev: &str, asset: &str, at: i64) -> FindingRecord {
        FindingRecord {
            id: id.to_string(),
            title: format!("Finding {id}"),
            severity: sev.to_string(),
            vuln_class: class.to_string(),
            status: "open".to_string(),
            asset_id: Some(asset.to_string()),
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: at,
        }
    }

    fn alert(
        id: i64,
        rule: &str,
        sev: &str,
        host: &str,
        promoted: Option<&str>,
    ) -> PassiveAlertRecord {
        PassiveAlertRecord {
            id,
            traffic_id: Some(id),
            rule_id: rule.to_string(),
            severity: sev.to_string(),
            title: format!("Alert {id}"),
            host: host.to_string(),
            path: format!("/p{id}"),
            evidence: String::new(),
            promoted_finding_id: promoted.map(str::to_string),
            created_at_ms: id,
        }
    }

    fn passive_id() -> &'static str {
        issue_defs::catalog()
            .iter()
            .find(|d| d.kind == issue_defs::IssueKind::Passive)
            .unwrap()
            .id
    }

    #[test]
    fn found_groups_by_definition_skips_promoted_alerts_and_filters_by_host() {
        let rule = passive_id();
        let raised = raised_of(
            vec![finding(
                "f1",
                "Manual thing",
                "high",
                "origin:shop.example:443",
                5,
            )],
            vec![
                alert(1, rule, "low", "shop.example:443", None),
                alert(2, rule, "medium", "api.example:8080", None),
                alert(3, rule, "critical", "api.example:8080", Some("f1")),
            ],
        );
        assert_eq!(
            raised.len(),
            3,
            "the promoted alert counts once, as its finding"
        );

        let groups = group(&raised, None, "");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].key, "Manual thing", "highest severity first");
        assert_eq!(raised[groups[0].instances[0]].host, "shop.example:443");
        let g = &groups[1];
        assert_eq!(g.name, issue_defs::find(rule).unwrap().name);
        assert_eq!((g.instances.len(), g.hosts), (2, 2));
        assert_eq!(g.severity, Some(Severity::Medium));
        assert_eq!(
            raised[g.instances[0]].source,
            Source::Alert(2),
            "newest first"
        );

        let api = group(&raised, None, "API.example");
        assert_eq!(api.len(), 1);
        assert_eq!(api[0].instances.len(), 1);
        assert!(group(&raised, None, "nowhere.example").is_empty());
    }

    #[test]
    fn a_host_filter_matches_the_host_name_exactly_and_agrees_with_the_host_count() {
        let rule = passive_id();
        let raised = raised_of(
            vec![
                // No request behind it, but its asset names the host: it counts.
                finding("f1", "Manual thing", "high", "origin:shop.test", 5),
                finding("f2", "Manual thing", "high", "origin:myshop.test:443", 6),
            ],
            vec![
                alert(1, rule, "low", "shop.test:443", None),
                alert(2, rule, "low", "SHOP.test:8443", None),
                alert(3, rule, "low", "myshop.test:443", None),
                alert(4, rule, "low", "[::1]:3000", None),
            ],
        );
        let shown = |host: &str| -> usize {
            group(&raised, Some(host), "")
                .iter()
                .map(|g| g.instances.len())
                .sum()
        };
        assert_eq!(shown("shop.test"), 3, "myshop.test is another host");
        assert_eq!(shown("myshop.test"), 2);
        assert_eq!(shown("::1"), 1);
        let counts = count_by_host(&raised);
        for host in ["shop.test", "myshop.test", "::1"] {
            assert_eq!(counts.get(host).copied(), Some(shown(host)), "{host}");
        }
        assert_eq!(hostname_of("Shop.Test"), "shop.test");
    }

    #[test]
    fn typical_severity_is_the_highest_raised_else_the_definitions_own() {
        let rule = passive_id();
        let def = issue_defs::find(rule).unwrap();
        let none = highest_raised(&[]);
        assert_eq!(typical(def, &none), (def.typical_severity, false));

        let raised = raised_of(
            Vec::new(),
            vec![
                alert(1, rule, "info", "a:1", None),
                alert(2, rule, "critical", "a:1", None),
            ],
        );
        assert_eq!(
            typical(def, &highest_raised(&raised)),
            (Severity::Critical, true)
        );
    }

    #[test]
    fn definitions_search_and_sort() {
        let none = HashMap::new();
        let all = definitions("", SortKey::Severity, false, &none);
        assert_eq!(all.len(), issue_defs::catalog().len());
        assert!(
            all.windows(2)
                .all(|w| w[0].typical_severity >= w[1].typical_severity)
        );
        let by_id = definitions("", SortKey::Id, true, &none);
        assert!(by_id.windows(2).all(|w| w[0].id >= w[1].id), "Z to A");

        let rule = passive_id();
        let found = definitions(&rule.to_ascii_lowercase(), SortKey::Name, false, &none);
        assert!(found.iter().any(|d| d.id == rule));
        assert!(definitions("no such issue anywhere", SortKey::Name, false, &none).is_empty());
    }

    /// One issue with `n` instances, over a workspace open on Issues.
    fn window(n: usize) -> (tempfile::TempDir, weft::Runtime<App>) {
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
        for _ in 0..20 {
            rt.advance(0.05);
            rt.frame();
        }
        rt.update(|app, act| app.open_pane(act, Pane::Issues));
        for _ in 0..20 {
            rt.run_proxied();
            rt.advance(0.05);
            rt.finish_rows();
            rt.frame();
        }
        rt.update(|app, _| {
            let rule = passive_id();
            app.issues.rev += 1;
            app.issues.raised = raised_of(
                Vec::new(),
                (0..n as i64)
                    .map(|i| {
                        alert(
                            i + 1,
                            rule,
                            "low",
                            &format!("h{}.example:443", i % 37),
                            None,
                        )
                    })
                    .collect(),
            );
            app.issues.loaded = true;
        });
        for _ in 0..20 {
            rt.advance(0.05);
            rt.frame();
        }
        (temp, rt)
    }

    #[test]
    fn a_long_instance_list_builds_only_the_rows_in_sight() {
        let (_temp, mut rt) = window(2000);
        assert!(
            rt.rect_of("issues-group-0").is_some(),
            "Issues is on screen"
        );
        let before = rt.stats();
        let frames = 20u32;
        for i in 0..frames {
            // Each frame runs the view again, as a change of state does.
            rt.update(|app, _| {
                app.issues.found_query = if i % 2 == 0 {
                    String::new()
                } else {
                    "h".into()
                }
            });
            rt.frame();
        }
        let mid = rt.stats();
        let per_view = (mid.rows_built - before.rows_built) / u64::from(frames);
        assert!(
            per_view < 100,
            "{per_view} rows built per view frame for 2000 instances"
        );
        for _ in 0..frames {
            rt.wheel(900.0, 400.0, 0.0, -120.0);
            rt.frame();
        }
        let after = rt.stats();
        let per_scroll = (after.rows_built - mid.rows_built) / u64::from(frames);
        assert!(
            per_scroll < 100,
            "{per_scroll} rows built per scrolled frame for 2000 instances"
        );
        assert!(
            after.elements_alive < 3000,
            "{} elements alive for 2000 instances",
            after.elements_alive
        );
    }
}

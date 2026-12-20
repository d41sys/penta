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
use proxy::issue_defs::{self, IssueDef, Severity};
use weft::kit::Choice;
use weft::{Act, Align, Builtin, Cx, El, Role, ScrollState, col, el, list, row};

use crate::App;
use crate::host::Host;
use crate::panes::intercept::table::control_w;
use crate::panes::refresh::{Due, Refresh};
use crate::panes::{Pane, findings};
use ui::{self, FadeScroll, Item, Kind, Tokens, grid, space, text_w};

/// Newest passive alerts read; the findings are read whole.
const ALERT_LIMIT: usize = 10_000;
const TOOLBAR: &str = "issues-toolbar";
const MODES: [&str; 2] = ["Found", "Definitions"];
const SORT_PANEL_W: f32 = 280.0;
const FOUND_SPLIT: &str = "issues-found-split";
const DEFS_SPLIT: &str = "issues-defs-split";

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

    fn label(self) -> &'static str {
        match self {
            SortKey::Name => "Name",
            SortKey::Severity => "Typical severity",
            SortKey::Kind => "Type",
            SortKey::Id => "Id",
        }
    }

    /// The two orders, the natural one first: highest severity first, else A to Z.
    fn orders(self) -> [&'static str; 2] {
        match self {
            SortKey::Severity => ["Highest first", "Lowest first"],
            _ => ["A to Z", "Z to A"],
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

fn severity_words(sev: Option<Severity>) -> &'static str {
    sev.map_or("Unrated", Severity::label)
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
                let alerts = store
                    .list_passive_alerts(ALERT_LIMIT)
                    .map_err(|e| e.to_string())?;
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
                s.error = None;
            }
            Err(e) => s.error = Some(e),
        }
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

/// The island header's actions (`panes::header_actions`): read the issues again.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    vec![
        ui::chrome_button("issues-reload", "Read issues again", Builtin::Refresh)
            .disabled(app.issues.loading || app.host.is_none())
            .on_press(|app: &mut App, _| reload(app))
            .build(cx)
            .tooltip("Read issues again"),
    ]
}

fn toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.issues;
    let modes_w = MODES
        .iter()
        .map(|l| text_w(tk.text.body.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + 2.0 * space::XXS;
    let defs = s.mode == Mode::Definitions;
    let settings_w = if defs { tk.control_h + tk.gap } else { 0.0 };
    // The host Found is narrowed to, as a chip that removes it.
    let host = s.host.as_deref().filter(|_| !defs).map(|h| {
        let label = format!("Host: {h}");
        let w = control_w(t, &label, true);
        let chip = ui::button(cx, "issues-host-chip", &label, Kind::Ghost)
            .icon(Builtin::Close)
            .on_press(|app: &mut App, _| {
                app.issues.host = None;
                app.issues.chosen_group = None;
            })
            .build(cx)
            .tooltip("Show every host");
        (chip, w)
    });
    let chip_w = host.as_ref().map_or(0.0, |(_, w)| w + tk.gap);
    let search_w = (width - 2.0 * tk.inset - modes_w - settings_w - chip_w - 2.0 * tk.gap)
        .min(control_w(t, "Search name, id or description", true).max(240.0))
        .max(120.0);
    let search = if defs {
        ui::field(
            cx,
            "issues-search",
            "Search definitions",
            s.def_query.clone(),
        )
        .placeholder("Search name, id or description")
        .on_change(|app: &mut App, _, v| app.issues.def_query = v)
    } else {
        ui::field(cx, "issues-search", "Search issues", s.found_query.clone())
            .placeholder("Search host, path or issue")
            .on_change(|app: &mut App, _, v| {
                app.issues.found_query = v;
                app.issues.chosen_group = None;
            })
    }
    .leading_icon(Builtin::Search)
    .clearable(true)
    .build(cx)
    .w(search_w);
    let mode = ui::segmented("issues-mode", "Show", MODES)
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
    let mut bar = ui::toolbar(TOOLBAR, width).start(Item::new(search, search_w));
    if let Some((chip, w)) = host {
        bar = bar.start(Item::new(chip, w));
    }
    if defs {
        let panel = s.sort_open.then(|| sort_panel(app, cx));
        bar = bar.table_settings(
            cx,
            "issues-sort",
            |app: &mut App, on| app.issues.sort_open = on,
            panel,
        );
    }
    bar.end(Item::new(mode, modes_w)).build(app, cx)
}

fn sort_panel(app: &App, cx: &Cx) -> El<App> {
    let s = &app.issues;
    let by = ui::radio_group(
        "issues-sort-by",
        "Sort by",
        SortKey::ALL.map(|k| Choice::new(k.label())),
    )
    .selected(SortKey::ALL.iter().position(|k| *k == s.sort))
    .on_select(|app: &mut App, _, i| {
        if let Some(&k) = SortKey::ALL.get(i) {
            app.issues.sort = k;
            app.issues.reversed = false;
        }
    })
    .build(cx);
    let order = ui::segmented("issues-sort-order", "Order", s.sort.orders())
        .selected(Some(usize::from(s.reversed)))
        .on_select(|app: &mut App, _, i| app.issues.reversed = i == 1)
        .build(cx);
    ui::popover_panel("issues-sort-panel", "issues-sort", "Sort definitions")
        .width(SORT_PANEL_W)
        .child(
            col()
                .w_full()
                .gap(space::MD)
                .child(by)
                .child(ui::text::label(cx.theme(), "Order"))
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

/// The split of `key` filling the body under the toolbar.
fn place(app: &App, cx: &Cx, key: &'static str) -> ui::Split {
    ui::split(
        key,
        "Resize the list and its detail",
        &app.issues.splits.get(key),
        (
            app.pane_width(cx, Pane::Issues),
            app.below_toolbar(cx, Pane::Issues),
        ),
    )
}

const GROUP_COLS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Issue", 96.0),
    grid::Col::text("Severity", 88.0),
    grid::Col::num("Hosts", 56.0).drops(1),
    grid::Col::num("Count", 64.0),
];

const INSTANCE_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Host", 128.0),
    grid::Col::fill("Where", 96.0),
    grid::Col::text("Kind", 104.0).drops(1),
];

const DEF_COLS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Name", 200.0),
    grid::Col::text("Typical severity", 128.0),
    grid::Col::text("Type", 72.0).drops(2),
    grid::Col::text("Id", 200.0).drops(1),
];

fn found(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.issues;
    let groups = s.groups();
    if groups.is_empty() {
        return if s.raised.is_empty() {
            ui::empty_state(
                cx,
                "issues-found-empty",
                "No issues found yet",
                Some(
                    "Findings and passive alerts appear here, grouped by the issue that raised them.",
                ),
                None,
            )
        } else {
            ui::empty_state(
                cx,
                "issues-found-none",
                "No issues match",
                Some("Nothing raised matches this host and search."),
                Some(
                    ui::button(cx, "issues-found-clear", "Show every issue", Kind::Quiet)
                        .on_press(|app: &mut App, _| {
                            app.issues.found_query.clear();
                            app.issues.host = None;
                        })
                        .build(cx),
                ),
            )
        };
    }
    let ink = grid::Ink::of(t);
    let split = place(app, cx, FOUND_SPLIT).list_detail(280.0, 320.0);
    let layout = split.layout();
    let table = grid::Table::new(&ink, &GROUP_COLS).fit(layout.first.0);
    let chosen = s
        .chosen_group
        .as_deref()
        .and_then(|k| groups.iter().position(|g| g.key == k))
        .unwrap_or(0);
    let rows = groups
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let key = g.key.clone();
            table
                .row(
                    i == chosen,
                    vec![
                        Some(grid::words(&ink, g.name.clone(), ink.body)),
                        Some(ui::tag(
                            cx,
                            severity_words(g.severity),
                            ui::tool::severity_tone(severity_words(g.severity)),
                        )),
                        Some(grid::figure(&ink, g.hosts.to_string())),
                        Some(grid::figure(&ink, g.instances.len().to_string())),
                    ],
                )
                .key(format!("issues-group-{i}"))
                .on_press(move |app: &mut App| app.issues.chosen_group = Some(key.clone()))
        })
        .collect();
    let note = format!(
        "{} in {}",
        ui::count_label(
            groups.iter().map(|g| g.instances.len()).sum(),
            "instance",
            "instances"
        ),
        ui::count_label(groups.len(), "issue", "issues")
    );
    let list = ui::part("issues-found-list")
        .bar(table.strip(t, "issues-found-list-strip"))
        .body([table.body(
            cx,
            "issues-groups",
            "issues-groups-scroll",
            rows,
            Some(note),
        )])
        .build(t);
    let detail = group_detail(cx, &groups, chosen, layout.second.0);
    split
        .build(cx, list, detail, |app| app.issues.splits.at(FOUND_SPLIT))
        .grow(1.0)
        .h(0.0)
}

fn group_detail(cx: &Cx, groups: &Rc<Vec<IssueGroup>>, chosen: usize, width: f32) -> El<App> {
    let t = cx.theme();
    let g = &groups[chosen];
    let mut lead = vec![
        ui::tag(
            cx,
            severity_words(g.severity),
            ui::tool::severity_tone(severity_words(g.severity)),
        ),
        ui::text::data_muted(t, g.key.clone())
            .min_w(0.0)
            .shrink(1.0),
    ];
    if let Some(def) = g.def {
        lead.insert(1, ui::text::label(t, def.kind.label()));
    }
    let actions: Vec<El<App>> = g
        .def
        .map(|def| {
            let id = def.id;
            ui::chrome_button(
                "issues-group-definition",
                "Open definition",
                Builtin::ExternalLink,
            )
            .on_press(move |app: &mut App, _| show_definition(app, id))
            .build(cx)
        })
        .into_iter()
        .collect();
    let head = ui::strip(cx, "issues-group-head").child(ui::strip_head(cx, lead, Vec::new()));
    ui::part("issues-found-detail")
        .title(g.name.clone())
        .actions(actions)
        .body([
            head,
            instances(cx, Rc::clone(groups), chosen, width)
                .grow(1.0)
                .h(0.0),
        ])
        .build(t)
}

/// The instances of group `at`: a virtual grid, so a group of thousands builds the rows in
/// sight only. Each opens in Findings.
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
        move |app: &App, cx: &Cx, i| {
            let ink = grid::Ink::of(cx.theme());
            let table = grid::Table::new(&ink, &INSTANCE_COLS).fit(width);
            let Some(r) = i.checked_sub(1) else {
                return table.head();
            };
            match groups[at]
                .instances
                .get(r)
                .and_then(|&place| app.issues.raised.get(place))
            {
                Some(r) => instance_row(cx, &table, &ink, r),
                None => el(),
            }
        },
    )
    .role(Role::Grid)
    .label("Instances")
    .a11y_grid(count + 1, INSTANCE_COLS.len())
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

fn instance_row(cx: &Cx, table: &grid::Table<'_>, ink: &grid::Ink, r: &Raised) -> El<App> {
    let source = r.source.clone();
    let place = if r.path.is_empty() {
        r.title.clone()
    } else {
        r.path.clone()
    };
    let host = if r.host.is_empty() {
        "No host".to_string()
    } else {
        r.host.clone()
    };
    table
        .row(
            false,
            vec![
                Some(ui::tag(
                    cx,
                    severity_words(r.severity),
                    ui::tool::severity_tone(severity_words(r.severity)),
                )),
                Some(grid::mono(ink, host, ink.body)),
                Some(grid::mono(ink, place, ink.body)),
                Some(grid::words(
                    ink,
                    match r.source {
                        Source::Finding(_) => "Finding",
                        Source::Alert(_) => "Passive alert",
                    },
                    ink.muted,
                )),
            ],
        )
        .cursor(weft::Cursor::Pointer)
        .tooltip("Open in Findings")
        .on_press_with(move |app: &mut App, act| open_instance(app, act, &source))
}

fn definitions_view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.issues;
    let highest = highest_raised(&s.raised);
    let defs = definitions(&s.def_query, s.sort, s.reversed, &highest);
    if defs.is_empty() {
        return ui::empty_state(
            cx,
            "issues-defs-none",
            "No definitions match",
            Some("Search by name, id, type or description."),
            Some(
                ui::button(cx, "issues-defs-clear", "Clear search", Kind::Quiet)
                    .on_press(|app: &mut App, _| app.issues.def_query.clear())
                    .build(cx),
            ),
        );
    }
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let split = place(app, cx, DEFS_SPLIT).list_detail(320.0, 320.0);
    let layout = split.layout();
    let table = grid::Table::new(&ink, &DEF_COLS).fit(layout.first.0);
    let chosen = s
        .chosen_def
        .and_then(|id| defs.iter().copied().find(|d| d.id == id))
        .unwrap_or(defs[0]);
    let rows = defs
        .iter()
        .map(|d| {
            let (sev, _) = typical(d, &highest);
            let id = d.id;
            table
                .row(
                    d.id == chosen.id,
                    vec![
                        Some(grid::words(&ink, d.name, ink.body)),
                        Some(ui::tag(
                            cx,
                            sev.label(),
                            ui::tool::severity_tone(sev.label()),
                        )),
                        Some(grid::words(&ink, d.kind.label(), ink.muted)),
                        Some(grid::mono(&ink, d.id, ink.muted)),
                    ],
                )
                .key(format!("issues-def-{}", d.id))
                .on_press(move |app: &mut App| app.issues.chosen_def = Some(id))
        })
        .collect();
    let note = ui::count_label(defs.len(), "definition", "definitions");
    let list = ui::part("issues-defs-list")
        .bar(table.strip(t, "issues-defs-list-strip"))
        .body([table.body(cx, "issues-defs", "issues-defs-scroll", rows, Some(note))])
        .build(t);
    let detail = definition_detail(cx, chosen, typical(chosen, &highest));
    split
        .build(cx, list, detail, |app| app.issues.splits.at(DEFS_SPLIT))
        .grow(1.0)
        .h(0.0)
}

fn definition_detail(cx: &Cx, def: &'static IssueDef, typical: (Severity, bool)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (sev, raised) = typical;
    let paragraph = |key: &str, title: &str, words: &str| {
        col()
            .key(key)
            .w_full()
            .gap(space::XS)
            .child(ui::text::body_strong(t, title))
            .child(ui::text::body(t, words).w_full())
    };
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
            "Typical severity",
            row()
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    sev.label(),
                    ui::tool::severity_tone(sev.label()),
                ))
                .child(ui::text::caption(
                    t,
                    if raised {
                        "Highest raised in this workspace"
                    } else {
                        "Not raised in this workspace"
                    },
                )),
        ))
        .child(fact(
            "issues-def-type",
            "Type",
            ui::text::body(t, def.kind.label()),
        ))
        .child(fact("issues-def-id", "Id", ui::text::data(t, def.id)));
    if let (Some(cwe), Some(url)) = (def.cwe, def.cwe_url()) {
        body = body.child(fact(
            "issues-def-cwe",
            "Weakness",
            ui::text::data(t, format!("CWE-{cwe}  {url}")).tooltip(url),
        ));
    }
    body = body
        .child(paragraph(
            "issues-def-description",
            "Description",
            def.description,
        ))
        .child(paragraph(
            "issues-def-remediation",
            "Remediation",
            def.remediation,
        ));
    if !def.references.is_empty() {
        let mut refs = col()
            .key("issues-def-references")
            .w_full()
            .gap(space::XS)
            .child(ui::text::body_strong(t, "References"));
        for (i, link) in def.references.iter().enumerate() {
            let url = (*link).to_string();
            refs = refs.child(
                ui::text::data(t, *link)
                    .key(format!("issues-def-ref-{i}"))
                    .color(t.colors.accent)
                    .role(weft::Role::Link)
                    .cursor(weft::Cursor::Pointer)
                    .tooltip("Open in browser")
                    .max_lines(2)
                    .on_press_with(move |_: &mut App, act| act.open_url(url.clone())),
            );
        }
        body = body.child(refs);
    }
    ui::part("issues-def-detail")
        .title(def.name)
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "issues-def-scroll", ui::Surface::Island)
            .pad_xy(tk.inset, space::LG)
            .child(body)])
        .build(t)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Issues);
    let s = &app.issues;
    let body = match s.mode {
        Mode::Definitions => definitions_view(app, cx),
        Mode::Found if app.host.is_none() => ui::empty_state(
            cx,
            "issues-no-workspace",
            "No workspace is open",
            Some("Open a workspace to see its issues."),
            None,
        ),
        Mode::Found if !s.loaded => ui::loading_state(cx, "issues-loading", "Reading issues…"),
        Mode::Found => match &s.error {
            Some(e) => ui::error_state(
                cx,
                "issues-error",
                &format!("Issues could not be read: {e}"),
                |app: &mut App, _| reload(app),
            ),
            None => found(app, cx),
        },
    };
    col()
        .key("issues-pane")
        .w_full()
        .h_full()
        .child(toolbar(app, cx, width))
        .child(body)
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
        assert!(rt.rect_of("issues-groups").is_some(), "Issues is on screen");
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

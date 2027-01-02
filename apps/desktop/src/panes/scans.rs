//! Scans pane: manages crawl, active audit, content, virtual host and hidden parameter discovery,
//! API schema, HTTP desync, headless browser crawl and AI app test tasks backed by `penta-proxy`.

mod ai_app;
mod detail;
mod guess_form;
mod guess_results;
mod guess_run;
mod host;
pub(crate) use ai_app::open_for as test_as_ai_app;
pub(crate) use host::{ScanRegistry, request_from_traffic};
pub(crate) use model::check_key;
#[cfg(test)]
mod account_tests;
#[cfg(test)]
mod guess_tests;
mod model;
mod wizard;
pub(crate) use guess_run::spec_of_api;

use std::time::{Duration, Instant};

use weft::kit::{ContextMenuModel, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, FileChoice, col};

use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use crate::panes::editor::pair;
use crate::panes::history::HistoryDetail;
use crate::panes::message::Message;
use ui::{self, Size, grid};

use proxy::active::AuditRequest;

use guess_form::{Agree, FilterText};
use model::{
    DetailTab, ScanControlAction, ScanKind, ScanState, ScanTaskDetail, ScanTaskSpec,
    ScanTaskSummary, ScanUiEvent, SelectedFinding, TaskFilter, ending_toast, filter_tasks,
    issue_total, progress_fraction, state_tone, upsert_task,
};
use wizard::WizardState;

/// The least time between two reads of a running scan's results: a fast one reports many
/// times a second.
const DETAIL_EVERY: Duration = Duration::from_millis(250);

#[derive(Default)]
pub struct State {
    pub tasks: Vec<ScanTaskSummary>,
    pub selected_id: Option<u64>,
    pub detail: Option<ScanTaskDetail>,
    /// When `detail` was last read while its scan ran, and whether it is to be read again.
    pub detail_at: Option<Instant>,
    pub detail_due: bool,
    pub detail_tab: DetailTab,
    pub detail_tabs_open: bool,
    pub selected_finding: Option<SelectedFinding>,
    /// Which exchange of the chosen AI check is shown, and whether its list is open.
    pub ai_exchange: usize,
    pub ai_exchange_open: bool,
    /// The History number of the exchange asked for last.
    pub proof_wanted: Option<i64>,
    /// The chosen issue's proof exchange, read from History, and its revision.
    pub proof: Option<HistoryDetail>,
    pub proof_rev: u64,
    pub proof_error: Option<String>,
    /// The proof's shared pair, and the message menus of its two halves.
    pub pair: pair::State,
    pub proof_request_menu: ContextMenuModel,
    pub proof_response_menu: ContextMenuModel,
    pub filter: TaskFilter,
    /// The Filter popover is open.
    pub filter_open: bool,
    pub filter_query: String,
    pub wizard_open: bool,
    pub wizard: WizardState,
    pub renaming: Option<(u64, String)>,
    /// What waits for a person to agree that it may change data.
    pub agree: Option<Agree>,
    /// The scan that question is about, and how many of its requests may change data.
    pub agree_about: Option<(ScanTaskSpec, usize)>,
    /// The workspace whose History is read for that count.
    pub counting: Option<u64>,
    /// Guessed names: what was hidden is listed too.
    pub show_hidden: bool,
    /// The filter over the chosen scan's answers, as typed while its popover is open.
    pub answers_filter: FilterText,
    pub answers_filter_open: bool,
    /// The message menu over the detail's issue, request and proof rows, and what it is for.
    pub menu: ContextMenuModel,
    pub menu_msg: Option<Message>,
    /// A row with no recorded exchange: its menu only copies this URL.
    pub menu_url: Option<String>,
    /// The scans table's share over the detail, the scan's over the chosen issue, and the
    /// issue's beside its proof exchange.
    pub split_list: ui::SplitState,
    pub split_issues: ui::SplitState,
    pub split_proof: ui::SplitState,
}

pub fn opened(app: &mut App, _act: &mut Act) {
    pair::load_wrap(app, |app| &mut app.scans.pair);
    refresh_tasks(app);
    wizard::refresh_oast_status(app);
    wizard::refresh_accounts(app);
}

pub fn refresh_tasks(app: &mut App) {
    let Some(host) = app.host.as_ref() else {
        return;
    };
    app.scans.tasks = host.list_scan_tasks();
    if let Some(id) = app.scans.selected_id {
        app.scans.detail = host.get_scan_task(id);
        if app.scans.detail.is_none() {
            app.scans.selected_id = None;
            app.scans.selected_finding = None;
            app.scans.proof = None;
            app.scans.proof_error = None;
        }
    }
}

/// The chosen scan reported: a running one's results are read at most once in [`DETAIL_EVERY`].
fn read_detail(app: &mut App, task: &ScanTaskSummary) {
    let recent = app
        .scans
        .detail_at
        .is_some_and(|at| at.elapsed() < DETAIL_EVERY);
    if let Some(detail) = app
        .scans
        .detail
        .as_mut()
        .filter(|d| d.summary.id == task.id)
        && task.state.is_running()
        && recent
    {
        detail.summary = task.clone();
        if !app.scans.detail_due {
            app.scans.detail_due = true;
            app.later(DETAIL_EVERY, |app, _| read_detail_now(app));
        }
        return;
    }
    read_detail_now(app);
}

fn read_detail_now(app: &mut App) {
    app.scans.detail_due = false;
    let Some(host) = app.host.as_ref() else {
        return;
    };
    if let Some(detail) = app.scans.selected_id.and_then(|id| host.get_scan_task(id)) {
        app.scans.detail = Some(detail);
        app.scans.detail_at = Some(Instant::now());
    }
}

pub(crate) fn on_task_event(app: &mut App, event: ScanUiEvent) {
    match event {
        ScanUiEvent::Updated { task } => {
            let task_id = task.id;
            // A task of a workspace that was switched away still reports until it stops.
            if !app.host.as_ref().is_some_and(|h| h.has_scan_task(task_id)) {
                return;
            }
            if app.scans.selected_id == Some(task_id) {
                read_detail(app, &task);
            }
            let ended = !task.state.is_running()
                && app
                    .scans
                    .tasks
                    .iter()
                    .any(|t| t.id == task_id && t.state.is_running());
            let toast = ended.then(|| ending_toast(&task)).flatten();
            let told = ended.then(|| model::ended(&task)).flatten();
            upsert_task(&mut app.scans.tasks, *task);
            if let Some((ended, took)) = told {
                app.job_ended(ended, took);
            }
            if let Some((tone, words)) = toast {
                app.toast(tone, words);
            }
        }
        ScanUiEvent::Removed { task_id } => {
            app.scans.tasks.retain(|t| t.id != task_id);
            if app.scans.selected_id == Some(task_id) {
                app.scans.selected_id = None;
                app.scans.detail = None;
                app.scans.selected_finding = None;
                app.scans.proof = None;
                app.scans.proof_error = None;
            }
            if app
                .scans
                .renaming
                .as_ref()
                .is_some_and(|(id, _)| *id == task_id)
            {
                app.scans.renaming = None;
            }
        }
    }
}

pub fn select_task(app: &mut App, task_id: u64) {
    app.scans.wizard_open = false;
    app.scans.renaming = None;
    let guessed = |app: &App| {
        let detail = app.scans.detail.as_ref();
        detail.is_some_and(|detail| guess_results::shows(detail.summary.kind))
    };
    let was_guessed = guessed(app);
    if app.scans.selected_id != Some(task_id) {
        app.scans.show_hidden = false;
        app.scans.answers_filter_open = false;
        app.scans.selected_id = Some(task_id);
        app.scans.selected_finding = None;
        app.scans.proof = None;
        app.scans.proof_error = None;
    }
    if let Some(host) = app.host.as_ref() {
        app.scans.detail = host.get_scan_task(task_id);
    }
    // Guessed names are in Requests, what the other scans find in Issues.
    app.scans.detail_tab = match (was_guessed, guessed(app), app.scans.detail_tab) {
        (false, true, DetailTab::Overview) => DetailTab::Discovered,
        (true, false, DetailTab::Discovered) => DetailTab::Overview,
        (_, _, tab) => tab,
    };
}

pub fn open_wizard(app: &mut App) {
    app.scans.wizard_open = true;
    app.scans.renaming = None;
    wizard::refresh_oast_status(app);
    wizard::refresh_accounts(app);
}

pub fn start_from_wizard(app: &mut App) {
    match app.scans.wizard.build_spec() {
        Ok(spec) => ask_first(app, Agree::Start, spec),
        Err(err) => app.toast(Tone::Danger, err),
    }
}

/// Does `what` with `spec`, after a question when it may change data.
fn ask_first(app: &mut App, what: Agree, spec: ScanTaskSpec) {
    if spec.kind.guesses_names() {
        if spec.unconfirmed() || spec.is_confirmed() {
            app.scans.agree = Some(what);
            app.scans.agree_about = Some((spec, 0));
        } else {
            go_ahead(app, what, spec);
        }
        return;
    }
    let Some(host) = app
        .host
        .clone()
        .filter(|_| spec.kind == ScanKind::ParamDiscovery)
    else {
        go_ahead(app, what, spec);
        return;
    };
    // Which requests those are is in History.
    if app.scans.counting == Some(app.workspace_epoch) {
        return;
    }
    app.scans.counting = Some(app.workspace_epoch);
    app.spawn(host.scan_asks_first(spec.clone()), move |app, _, count| {
        app.scans.counting = None;
        match count {
            Ok(0) => go_ahead(app, what, spec),
            Ok(count) => {
                app.scans.agree = Some(what);
                app.scans.agree_about = Some((spec, count));
            }
            Err(err) => app.toast(Tone::Danger, err),
        }
    });
}

/// The person agreed that data may change: what waited for it goes ahead.
fn agreed(app: &mut App) {
    let about = app.scans.agree_about.take();
    if let (Some(what), Some((mut spec, _))) = (app.scans.agree.take(), about) {
        if spec.kind == ScanKind::ParamDiscovery {
            spec.params.confirmed = true;
        } else {
            spec.discovery.confirmed = true;
        }
        go_ahead(app, what, spec);
    }
}

fn go_ahead(app: &mut App, what: Agree, spec: ScanTaskSpec) {
    match what {
        Agree::Start => start(app, spec),
        Agree::Rerun(id) => rerun(app, id),
        Agree::GoOn(id) => go_on(app, id),
    }
}

/// The chosen task `id` is sent again or goes on. A person who agreed to what it may change is
/// asked again.
fn again(app: &mut App, id: u64, what: Agree) {
    let detail = app.scans.detail.as_ref().filter(|d| d.summary.id == id);
    match detail.filter(|detail| detail.spec.is_confirmed()) {
        Some(detail) => {
            let spec = detail.spec.clone();
            ask_first(app, what, spec);
        }
        None => match what {
            Agree::Start => {}
            Agree::Rerun(id) => rerun(app, id),
            Agree::GoOn(id) => go_on(app, id),
        },
    }
}

/// The chosen task goes on where it ended early.
pub fn go_on_task(app: &mut App, id: u64) {
    again(app, id, Agree::GoOn(id));
}

fn go_on(app: &mut App, id: u64) {
    let Some(host) = app.host.clone() else {
        return;
    };
    match host.go_on_scan_task(id, app.ui.clone()) {
        Ok(()) => {
            app.may_notify();
            app.scans.answers_filter_open = false;
            refresh_tasks(app);
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
}

/// A native file panel's answer.
pub fn on_file_choice(app: &mut App, choice: &FileChoice) {
    guess_form::on_file_choice(app, choice);
}

fn start(app: &mut App, spec: ScanTaskSpec) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("scans.not_open"));
        return;
    };
    let ui = app.ui.clone();
    let guesses = guess_results::shows(spec.kind);
    match host.start_scan_task(spec, ui) {
        Ok(id) => {
            if guesses && app.headless() {
                wait_for_end(&host, id);
            }
            app.may_notify();
            app.scans.wizard_open = false;
            app.scans.tasks = host.list_scan_tasks();
            select_task(app, id);
            app.toast(Tone::Success, app.format("scans.started", &[("id", &id)]));
            if app.headless() {
                // A script's clock is not the scan's: what it reads next is the ended scan.
                app.spawn(async move { host.scan_ended(id).await }, |app, _, ()| {
                    refresh_tasks(app);
                });
            }
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
}

/// Holds a headless run until the guesses are in, as [`App::spawn`] does for other work: a
/// script's clock is simulated, and the pace of the requests is not.
fn wait_for_end(host: &Host, id: u64) {
    let runs = || {
        let tasks = host.list_scan_tasks();
        tasks.iter().any(|t| t.id == id && t.state.is_running())
    };
    host.runtime().block_on(async {
        let ended = async {
            while runs() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        // One that does not end is shown as it is then.
        let _ = tokio::time::timeout(Duration::from_secs(30), ended).await;
    });
}

/// The task that scans one message (the message menu's Scan ›): an active audit of its request
/// or the passive rules over its response. A recorded exchange is scanned by its History id;
/// a held one (Repeater, Intercept) by its raw request, and its raw response for a passive
/// scan.
fn message_spec(msg: &Message, active: bool) -> Result<ScanTaskSpec, String> {
    let kind = if active {
        ScanKind::Audit
    } else {
        ScanKind::Passive
    };
    let mut spec = ScanTaskSpec::default_for(kind);
    spec.name = format!(
        "{} {} {}",
        if active {
            "Active scan"
        } else {
            "Passive scan"
        },
        msg.method,
        msg.url
    );
    if let Some(id) = msg.record {
        spec.traffic_ids = vec![id];
        return Ok(spec);
    }
    let request = raw_request(msg)?;
    if !active && msg.response.is_none() {
        return Err(crate::i18n::text("scans.error.no_response"));
    }
    spec.requests = vec![request];
    spec.response.clone_from(&msg.response);
    Ok(spec)
}

/// The request of a message History does not hold, as the scans send it.
fn raw_request(msg: &Message) -> Result<AuditRequest, String> {
    if msg.request.is_empty() {
        return Err(crate::i18n::text("scans.error.no_request"));
    }
    let raw = crate::panes::editor::raw::Raw::parse(&msg.request);
    let skip = ["host", "content-length", "transfer-encoding", "connection"];
    // A body that is not text is only described in the raw request.
    let body = match &msg.request_body {
        Some(bytes) => bytes.clone(),
        None => raw.body.as_bytes().to_vec(),
    };
    Ok(AuditRequest {
        method: msg.method.clone(),
        url: msg.url.clone(),
        headers: raw
            .headers()
            .into_iter()
            .filter(|(n, _)| !skip.iter().any(|s| n.eq_ignore_ascii_case(s)))
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body,
    })
}

/// Start a passive or an active scan of `msg` and show its task in Scans.
pub fn scan_message(app: &mut App, act: &mut Act, msg: &Message, active: bool) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("scans.not_open"));
        return;
    };
    let started =
        message_spec(msg, active).and_then(|spec| host.start_scan_task(spec, app.ui.clone()));
    match started {
        Ok(id) => {
            app.may_notify();
            app.open_pane(act, Pane::Scans);
            app.scans.tasks = host.list_scan_tasks();
            select_task(app, id);
            let key = if active {
                "scans.started_active"
            } else {
                "scans.started_passive"
            };
            app.toast(Tone::Success, app.format(key, &[("id", &id)]));
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
}

pub fn control_task(app: &mut App, task_id: Option<u64>, action: ScanControlAction) {
    let Some(host) = app.host.as_ref() else {
        return;
    };
    host.control_scan_task(task_id, action, app.ui.clone());
    refresh_tasks(app);
}

pub fn commit_rename(app: &mut App) {
    let Some((task_id, name)) = app.scans.renaming.take() else {
        return;
    };
    let Some(host) = app.host.as_ref() else {
        return;
    };
    host.rename_scan_task(task_id, name, app.ui.clone());
    refresh_tasks(app);
}

pub fn delete_task(app: &mut App, task_id: u64) {
    let Some(host) = app.host.as_ref() else {
        return;
    };
    host.delete_scan_task(task_id, app.ui.clone());
    app.scans.tasks.retain(|t| t.id != task_id);
    if app.scans.selected_id == Some(task_id) {
        app.scans.selected_id = None;
        app.scans.detail = None;
        app.scans.selected_finding = None;
        app.scans.proof = None;
        app.scans.proof_error = None;
    }
}

pub fn rerun_task(app: &mut App, task_id: u64) {
    again(app, task_id, Agree::Rerun(task_id));
}

fn rerun(app: &mut App, task_id: u64) {
    let Some(host) = app.host.clone() else {
        return;
    };
    match host.rerun_scan_task(task_id, app.ui.clone()) {
        Ok(new_id) => {
            app.may_notify();
            app.scans.tasks = host.list_scan_tasks();
            select_task(app, new_id);
            app.toast(
                Tone::Success,
                app.format("scans.started", &[("id", &new_id)]),
            );
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
}

/// The header's sub-tabs (`panes::subtabs`): Scans has one view, so none.
pub fn subtabs(_app: &App) -> Vec<ui::SubTab> {
    Vec::new()
}

/// The header's sub-tab at `index` was chosen: Scans has none.
pub fn select_section(_app: &mut App, _index: usize) {}

/// The island header's tools: search, the count and the status Filter over the scans, Refresh,
/// Pause, Resume and Stop all, New scan.
pub fn header_actions(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let s = &app.scans;
    let any_running = s.tasks.iter().any(|task| task.state.is_running());
    let mut bar = ui::header_tools("scans-toolbar");
    if !s.tasks.is_empty() {
        let shown = filter_tasks(&s.tasks, &s.filter_query, s.filter).len();
        let count = if shown == s.tasks.len() {
            cx.plural("scans.count", shown as f64, &[("count", &shown)])
        } else {
            cx.format(
                "scans.shown_of",
                &[("shown", &shown), ("total", &s.tasks.len())],
            )
        };
        let panel = s.filter_open.then(|| {
            let at = TaskFilter::ALL
                .iter()
                .position(|&f| f == s.filter)
                .unwrap_or(0);
            ui::popover_panel("scans-filter-panel", "scans-filter", cx.text("ui.filter"))
                .width(280.0)
                .child(ui::form::field(
                    cx,
                    "scans-filter-state-field",
                    cx.text("ui.status"),
                    ui::segmented(
                        "scans-filter-state",
                        cx.text("scans.status_label"),
                        TaskFilter::ALL.map(|f| cx.text(f.key())),
                    )
                    .selected(Some(at))
                    .on_select(|app: &mut App, _, i| {
                        if let Some(&f) = TaskFilter::ALL.get(i) {
                            app.scans.filter = f;
                        }
                    })
                    .build(cx),
                ))
                .on_reset(s.filter != TaskFilter::All, |app: &mut App, _| {
                    app.scans.filter = TaskFilter::All;
                })
                .on_close(|app: &mut App, _| app.scans.filter_open = false)
                .build(cx)
        });

        bar = bar
            .search(
                "scans-filter-query",
                cx.text("scans.search"),
                &s.filter_query,
                |app: &mut App, v| app.scans.filter_query = v,
            )
            .count(count)
            .filter(
                "scans-filter",
                usize::from(s.filter != TaskFilter::All),
                |app: &mut App, open| app.scans.filter_open = open,
                panel,
            );
    }
    bar = bar.primary(
        "scans-new",
        cx.text("scans.new"),
        Some(Builtin::Plus),
        s.wizard_open,
        |app: &mut App, _| open_wizard(app),
    );
    // With no scan there is nothing to refresh, pause or stop.
    if s.tasks.is_empty() {
        return bar;
    }
    bar.tool(
        "scans-refresh",
        cx.text("ui.refresh"),
        Builtin::Refresh,
        false,
        |app: &mut App, _| {
            app.refreshing(|app| {
                refresh_tasks(app);
                wizard::refresh_oast_status(app);
            });
        },
    )
    .more(
        MenuOption::new(cx.text("scans.pause_all"))
            .icon(Builtin::Pause)
            .disabled(!any_running)
            .on_press(|app, _| control_task(app, None, ScanControlAction::Pause)),
    )
    .more(
        MenuOption::new(cx.text("scans.resume_all"))
            .icon(Builtin::Play)
            .disabled(!any_running)
            .on_press(|app, _| control_task(app, None, ScanControlAction::Resume)),
    )
    .more(
        MenuOption::new(cx.text("scans.stop_all"))
            .icon(Builtin::CircleX)
            .danger(true)
            .disabled(!any_running)
            .on_press(|app, _| control_task(app, None, ScanControlAction::Stop)),
    )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Scans);
    let size = Size::of(width);
    let s = &app.scans;

    let body = if s.wizard_open {
        wizard::view(app, cx, width)
    } else if s.tasks.is_empty() {
        ui::empty_state(
            cx,
            "scans-list-empty",
            cx.text("scans.empty"),
            Some(cx.text("scans.empty_hint")),
            None,
        )
    } else {
        let results = results_part(app, cx, width, false);
        let body = if s.selected_id.is_some() {
            let split = ui::split(
                "scans-split",
                cx.text("scans.resize"),
                &s.split_list,
                app.body_box(cx, Pane::Scans),
            )
            .over(0.36);
            let detail = detail::view(app, cx, size, split.layout().second);
            split.build(cx, results, detail, |app| &mut app.scans.split_list)
        } else {
            results
        };
        body.w_full().h_full()
    };

    col()
        .key("scans-pane")
        .w_full()
        .h_full()
        .child(body)
        .children(guess_form::dialogs(app, cx))
}

/// What a scan's Status cell says: the state, and how far it got while it runs.
fn status_text(cx: &Cx, task: &ScanTaskSummary) -> String {
    let pct = (progress_fraction(task) * 100.0).round() as usize;
    let state = cx.text(task.state.key());
    match task.state {
        ScanState::Finished => state.to_string(),
        _ if task.items_total == 0 => state.to_string(),
        _ => format!("{state} {pct}%"),
    }
}

/// The scans, as a part on the shared table. `block` draws it as tall as its rows, for a page
/// that scrolls as a whole.
pub(crate) fn results_part(app: &App, cx: &Cx, width: f32, block: bool) -> El<App> {
    let t = cx.theme();
    let s = &app.scans;
    let part = ui::part("scans-results").title(cx.text("scans.title"));
    let visible = filter_tasks(&s.tasks, &s.filter_query, s.filter);
    if visible.is_empty() {
        return part
            .body([ui::empty_state(
                cx,
                "scans-list-none",
                cx.text("scans.no_match"),
                None,
                Some(
                    ui::button(cx, "scans-list-clear", cx.text("ui.clear"), ui::Kind::Quiet)
                        .on_press(|app: &mut App, _| {
                            app.scans.filter_query.clear();
                            app.scans.filter = TaskFilter::All;
                        })
                        .build(cx),
                ),
            )])
            .build(t);
    }
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let cols = [
        grid::Col::fill(cx.text("scans.col.scan"), 160.0),
        grid::Col::fill(cx.text("scans.col.target"), 180.0).drops(3),
        grid::Col::text(cx.text("ui.type"), 160.0).drops(1),
        grid::Col::text(cx.text("ui.status"), 150.0),
        grid::Col::num(cx.text("scans.col.issues"), 88.0),
        grid::Col::num(cx.text("scans.col.started"), 88.0).drops(2),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows: Vec<El<App>> = visible
        .iter()
        .map(|task| {
            let id = task.id;
            let state_color = match state_tone(task.state) {
                Tone::Danger => t.colors.danger,
                Tone::Warning => t.colors.warning,
                Tone::Success => t.colors.success,
                _ if task.state.is_running() => ink.body,
                _ => ink.muted,
            };
            let cells = [
                grid::words(&ink, task.name.clone(), ink.body),
                grid::mono(&ink, task.target.clone(), ink.body),
                grid::words(&ink, cx.text(task.kind.short_key()), ink.body),
                grid::words(&ink, status_text(cx, task), state_color),
                grid::figure(&ink, issue_total(task).to_string()),
                grid::figure(&ink, ui::clock(task.created_at_ms)),
            ];
            table
                .row(s.selected_id == Some(id), cells.into_iter().map(Some))
                .key(format!("scans-task-{id}"))
                .on_press(move |app: &mut App| select_task(app, id))
        })
        .collect();
    let list = if block {
        col()
            .key("scans-task-list")
            .w_full()
            .shrink(0.0)
            .children(rows)
    } else {
        table.body(cx, "scans-task-list", "scans-task-rows", rows, None)
    };
    part.bar(table.strip(t, "scans-results-strip"))
        .body([list])
        .build(t)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::Arc;

    use domain::{BlobStore, EventBus, WorkspaceStore};
    use policy::{EgressPacer, NoiseProfile, ScopePolicy};
    use proxy::browser::{BrowserCrawlReport, CrawledPage, MarkedRequest, PageForm, ScriptRequest};
    use proxy::crawler::{CrawlReport, DiscoveredForm};
    use proxy::wordlists::WordSource;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    use super::host::{
        MAX_LOG_LINES, MAX_TASKS, ScanDeps, ScanRegistry, enabled_active_checks,
        log_marked_requests, run_task_in_registry,
    };
    use super::model::{
        ApiOptions, ScanControlAction, ScanKind, ScanState, ScanTaskSpec, api_spec_requests,
        parse_seeds, parse_traffic_ids, requests_from_browser_crawl, requests_from_crawl,
        validate_spec,
    };
    use super::wizard::WizardState;

    pub(super) fn test_deps(policy: ScopePolicy) -> (ScanDeps, std::path::PathBuf) {
        // Two tests can start in one millisecond, and one of them locks its blobs.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-weft-scans-test-{}-{}-{}",
            std::process::id(),
            super::model::now_ms(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = WorkspaceStore::open_in_memory().unwrap();
        let blobs = BlobStore::open(dir.join("blobs")).unwrap();
        let deps = ScanDeps {
            workspace_dir: dir.clone(),
            store,
            blobs,
            bus: EventBus::new(),
            scope: Arc::new(Mutex::new(policy)),
            pacer: Arc::new(Mutex::new(EgressPacer::from_profile(
                NoiseProfile::default(),
            ))),
            proxy: Arc::new(Mutex::new(None)),
            sessions: Arc::new(proxy::SessionRegistry::new()),
            vault: protect::AgentVaultBroker::ephemeral(),
            active_oast: Arc::new(Mutex::new(None)),
            active_oast_dns: Arc::new(Mutex::new(None)),
            callback_server: None,
        };
        (deps, dir)
    }

    #[test]
    fn a_scan_that_stopped_itself_was_stopped_by_its_signed_scope() {
        let registry = ScanRegistry::new();
        let mut spec = ScanTaskSpec::default_for(ScanKind::Discovery);
        spec.seeds = vec!["https://shop.test/".into()];
        let (id, _, _) = registry.insert_task(spec).unwrap();
        let mut told = Vec::new();
        registry.update(id, |e| {
            told.push(e.stopped_by_scope());
            e.end(
                proxy::scan_report::ScanEnding::Stopped,
                proxy::scan_report::Untested::default(),
            );
            told.push(e.stopped_by_scope());
            e.control.stop();
            told.push(e.stopped_by_scope());
        });
        // Running, ended by itself, stopped by the person.
        assert_eq!(told, [false, true, false]);
    }

    #[test]
    fn a_scan_that_ended_is_told_by_its_kind_end_count_and_time() {
        use crate::shell::job_ended::{Count, End, Ended, Job};

        let mut spec = ScanTaskSpec::default_for(ScanKind::Crawl);
        spec.seeds = vec!["https://shop.test/".into()];
        let (_, mut task, _) = ScanRegistry::new().insert_task(spec).unwrap();
        assert_eq!(super::model::ended(&task), None);
        task.state = ScanState::Failed;
        // It was made long ago and went on just now.
        task.created_at_ms -= 3_600_000;
        task.finished_at_ms = Some(task.started_at_ms + 31_000);
        task.requests_sent = 7;
        task.issue_counts = [("High".to_string(), 2), ("Low".to_string(), 1)].into();
        let crawl = Ended {
            job: Job::Crawl,
            end: End::Failed,
            count: Some(Count::Requests(7)),
        };
        let took = std::time::Duration::from_secs(31);
        assert_eq!(super::model::ended(&task), Some((crawl, took)));
        task.kind = ScanKind::CrawlAndAudit;
        task.state = ScanState::Incomplete;
        let scan = Ended {
            job: Job::Scan,
            end: End::Incomplete,
            count: Some(Count::Issues(3)),
        };
        assert_eq!(super::model::ended(&task), Some((scan, took)));

        // What these look for is no issue.
        task.issue_counts.clear();
        task.paths_found = 120;
        let count = |task: &_| super::model::ended(task).and_then(|(ended, _)| ended.count);
        task.kind = ScanKind::Discovery;
        assert_eq!(count(&task), Some(Count::Paths(120)));
        task.kind = ScanKind::ParamDiscovery;
        assert_eq!(count(&task), Some(Count::Parameters(120)));
        task.kind = ScanKind::VirtualHosts;
        assert_eq!(count(&task), Some(Count::Hosts(120)));

        // The person stopped it, so they know.
        task.state = ScanState::Stopped;
        assert_eq!(super::model::ended(&task), None);
    }

    #[tokio::test]
    async fn a_scan_its_signed_scope_stopped_is_told_as_stopped() {
        use crate::shell::job_ended::End;

        if !crate::alone::alone().unwrap() {
            return;
        }
        let (deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], true));
        let reg = Arc::new(ScanRegistry::new());
        let mut spec = ScanTaskSpec::default_for(ScanKind::Crawl);
        spec.seeds = vec!["http://127.0.0.1:9/".into()];
        for by_person in [false, true] {
            let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
            if by_person {
                control.stop();
            }
            policy::stop::stop_sending(std::time::Duration::from_secs(3)).await;
            run_task_in_registry(
                Arc::clone(&reg),
                None,
                deps.clone(),
                id,
                spec.clone(),
                Vec::new(),
                control,
            )
            .await;
            let task = reg.get(id).unwrap().summary;
            assert_eq!(task.state, ScanState::Stopped);
            let told = super::model::ended(&task).map(|(ended, _)| ended.end);
            assert_eq!(told, (!by_person).then_some(End::Stopped));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_scan_sends_nothing_more_once_history_fails() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let (deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], true));
        let blobs = dir.join("blobs");
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o500)).unwrap();
        let reg = Arc::new(ScanRegistry::new());

        let mut discovery = ScanTaskSpec::default_for(ScanKind::Discovery);
        discovery.seeds = vec![format!("http://{addr}/a/"), format!("http://{addr}/b/")];
        discovery.discovery.wordlist = WordSource::Words(vec!["admin".into()]);
        discovery.discovery.concurrency = 1;
        let mut api = ScanTaskSpec::default_for(ScanKind::Api);
        api.requests = vec![proxy::active::AuditRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}/api?q=1"),
            headers: Default::default(),
            body: Vec::new(),
        }];
        api.api.active_audit = true;

        for spec in [discovery, api] {
            let kind = spec.kind;
            let before = hits.load(Ordering::SeqCst);
            let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
            run_task_in_registry(
                Arc::clone(&reg),
                None,
                deps.clone(),
                id,
                spec,
                Vec::new(),
                control,
            )
            .await;
            assert_eq!(hits.load(Ordering::SeqCst) - before, 1, "{kind:?}");
            let detail = reg.get(id).unwrap();
            assert_eq!(detail.summary.state, ScanState::Failed);
            // The audit the API scan did not get to lists its request.
            assert_eq!(
                detail.untested.total(),
                usize::from(kind == ScanKind::Api),
                "{kind:?}"
            );
        }

        server.abort();
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_recorded_request_too_large_to_read_is_counted_as_not_tested() {
        use proxy::scan_report::UntestedReason;

        let (deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], true));
        let body = vec![b'a'; proxy::DEFAULT_MAX_DECODED_BYTES + 1];
        let hash = deps.blobs.put(&body, &domain::blobs::pin()).unwrap();
        let traffic = deps
            .store
            .record_traffic(&domain::TrafficRecord {
                id: 0,
                timestamp_ms: 1,
                method: "POST".into(),
                host: "127.0.0.1:9".into(),
                path: "/upload?q=1".into(),
                status_code: 200,
                request_blob_hash: Some(hash),
                response_blob_hash: None,
                request_headers_json: "[]".into(),
                response_headers_json: "[]".into(),
                scheme: domain::TrafficScheme::Http,
                tool: domain::TrafficTool::Proxy,
                http_version: String::new(),
                state: domain::TrafficState::Complete,
                state_reason: String::new(),
                request_body_missing: false,
            })
            .unwrap();
        let reg = Arc::new(ScanRegistry::new());
        for (kind, active_audit, stopped) in [
            (ScanKind::Audit, false, false),
            (ScanKind::Api, false, false),
            (ScanKind::Api, true, false),
            (ScanKind::ParamDiscovery, false, false),
            (ScanKind::Desync, false, false),
            (ScanKind::Api, false, true),
            (ScanKind::Desync, false, true),
        ] {
            let mut spec = ScanTaskSpec::default_for(kind);
            spec.traffic_ids = vec![traffic];
            spec.api.active_audit = active_audit;
            let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
            let mut ends = ScanState::Incomplete;
            if stopped {
                control.stop();
                ends = ScanState::Stopped;
            }
            let deps = deps.clone();
            run_task_in_registry(Arc::clone(&reg), None, deps, id, spec, Vec::new(), control).await;
            let detail = reg.get(id).unwrap();
            assert_eq!(detail.summary.state, ends, "{kind:?}");
            assert_eq!(detail.summary.untested, 1, "{kind:?}");
            assert_eq!(detail.untested.count(UntestedReason::Unreadable), 1);
            assert!(detail.untested.listed()[0].url.ends_with("/upload?q=1"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn chosen_history_rows_that_cannot_be_read_are_counted_as_not_tested() {
        use proxy::scan_report::UntestedReason;

        let (deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], true));
        let record = |request_blob_hash: Option<String>, response_blob_hash: Option<String>| {
            deps.store
                .record_traffic(&domain::TrafficRecord {
                    id: 0,
                    timestamp_ms: 1,
                    method: "POST".into(),
                    host: "127.0.0.1:9".into(),
                    path: "/lost".into(),
                    status_code: 200,
                    request_blob_hash,
                    response_blob_hash,
                    request_headers_json: "[]".into(),
                    response_headers_json: "[]".into(),
                    scheme: domain::TrafficScheme::Http,
                    tool: domain::TrafficTool::Proxy,
                    http_version: String::new(),
                    state: domain::TrafficState::Complete,
                    state_reason: String::new(),
                    request_body_missing: false,
                })
                .unwrap()
        };
        let lost = Some("0".repeat(64));
        let whole = record(None, None);
        let reg = Arc::new(ScanRegistry::new());
        for (kind, traffic_ids) in [
            (ScanKind::Audit, vec![999, record(lost.clone(), None)]),
            (ScanKind::Passive, vec![whole, 999, record(None, lost)]),
        ] {
            let mut spec = ScanTaskSpec::default_for(kind);
            spec.traffic_ids = traffic_ids;
            let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
            let deps = deps.clone();
            run_task_in_registry(Arc::clone(&reg), None, deps, id, spec, Vec::new(), control).await;
            let detail = reg.get(id).unwrap();
            assert_eq!(detail.summary.state, ScanState::Incomplete, "{kind:?}");
            assert_eq!(detail.summary.untested, 2, "{kind:?}");
            assert_eq!(detail.untested.count(UntestedReason::Gone), 1);
            assert_eq!(detail.untested.count(UntestedReason::NotRead), 1);
            assert_eq!(detail.untested.listed()[0].url, "History #999");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_scan_that_got_no_answer_ends_incomplete() {
        use proxy::scan_report::UntestedReason;

        let (deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], true));
        // A port nothing listens on.
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let url = format!("http://{closed}/api?q=1");
        let reg = Arc::new(ScanRegistry::new());
        let run = async |spec: ScanTaskSpec| {
            let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
            let deps = deps.clone();
            run_task_in_registry(Arc::clone(&reg), None, deps, id, spec, Vec::new(), control).await;
            reg.get(id).unwrap()
        };
        let mut ended = Vec::new();
        for (kind, active_audit) in [
            (ScanKind::Api, false),
            (ScanKind::Api, true),
            (ScanKind::Discovery, false),
            (ScanKind::Desync, false),
        ] {
            let mut spec = ScanTaskSpec::default_for(kind);
            spec.api.active_audit = active_audit;
            if kind == ScanKind::Discovery {
                spec.seeds = vec![format!("http://{closed}/")];
            } else {
                spec.requests = vec![proxy::active::AuditRequest {
                    method: "GET".to_string(),
                    url: url.clone(),
                    headers: Default::default(),
                    body: Vec::new(),
                }];
            }
            ended.push((kind, active_audit, run(spec).await));
        }
        let states: Vec<_> = ended.iter().map(|(.., d)| d.summary.state).collect();
        assert_eq!(states, [ScanState::Incomplete; 4]);
        for (kind, active_audit, detail) in ended {
            let listed = detail.untested.listed();
            assert!(detail.untested.count(UntestedReason::NoAnswer) > 0);
            assert_eq!(detail.summary.untested, listed.len(), "{kind:?}");
            if active_audit {
                // The audit lists the request by its inputs; the API scan adds no second line.
                assert!(listed.iter().all(|left| left.input.is_some()), "{listed:?}");
            } else {
                assert_eq!(listed.len(), 1, "{kind:?}: {listed:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_scan_that_left_inputs_untested_ends_incomplete() {
        use proxy::scan_report::UntestedReason;
        use weft::kit::Tone;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let (deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], true));
        let reg = Arc::new(ScanRegistry::new());
        let request = |target: &str| proxy::active::AuditRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}{target}"),
            headers: Default::default(),
            body: Vec::new(),
        };
        let spec = |requests, budget| {
            let mut spec = ScanTaskSpec::default_for(ScanKind::Audit);
            spec.requests = requests;
            spec.audit.checks = vec![proxy::active::CheckId::XssReflected];
            spec.audit.test_headers = Vec::new();
            spec.audit.max_requests = budget;
            spec
        };
        let run = async |spec: ScanTaskSpec, stopped: bool| {
            let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
            if stopped {
                control.stop();
            }
            let deps = deps.clone();
            run_task_in_registry(Arc::clone(&reg), None, deps, id, spec, Vec::new(), control).await;
            reg.get(id).unwrap()
        };

        // The budget covers the first request only.
        let requests = vec![request("/?a=1"), request("/?b=1"), request("/?c=1")];
        let detail = run(spec(requests.clone(), 4), false).await;
        assert_eq!(detail.summary.state, ScanState::Incomplete);
        assert_eq!((detail.summary.items_done, detail.summary.untested), (1, 2));
        assert_eq!(detail.untested.count(UntestedReason::BudgetSpent), 2);
        assert_eq!(
            super::ending_toast(&detail.summary),
            Some((Tone::Warning, "Incomplete: 2 inputs not tested".to_string()))
        );

        // What the strategy leaves out does not make the scan incomplete.
        let left_out = vec![request("/?a=1&csrf_token=2")];
        let detail = run(spec(left_out, 100), false).await;
        assert_eq!(detail.summary.state, ScanState::Finished);
        assert_eq!(
            super::ending_toast(&detail.summary),
            Some((Tone::Success, "Finished: 1 input skipped".to_string()))
        );

        // A stopped scan keeps its state, sends nothing and lists what was left.
        let detail = run(spec(requests, 100), true).await;
        assert_eq!(detail.summary.state, ScanState::Stopped);
        assert_eq!(detail.summary.requests_sent, 0);
        assert_eq!(detail.untested.count(UntestedReason::Stopped), 3);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_seeds_normalizes_dedupes_and_rejects_non_http() {
        let (seeds, rejected) = parse_seeds(
            "example.test\nhttps://example.test/\nhttp://127.0.0.1:8080/app\nhttps://a.test/x?ids=1,2\r\nftp://bad.test/file\nnot a url\na.test,b.test\nhttps://c.test/,https://d.test/",
        );
        assert_eq!(
            seeds,
            vec![
                "https://example.test/".to_string(),
                "http://127.0.0.1:8080/app".to_string(),
                "https://a.test/x?ids=1,2".to_string()
            ]
        );
        assert_eq!(
            rejected,
            vec![
                "ftp://bad.test/file",
                "not a url",
                "a.test,b.test",
                "https://c.test/,https://d.test/"
            ]
        );
        assert_eq!(
            parse_traffic_ids("#12, 15-20\n12 -3,7"),
            (vec![12, 7], vec!["15-20".to_string(), "-3".to_string()])
        );
    }

    #[test]
    fn a_number_that_cannot_be_read_blocks_only_the_scan_it_is_for() {
        let form = |kind| WizardState {
            kind,
            seeds_text: "https://shop.test/?q=1".into(),
            ..WizardState::default()
        };
        type Mistype = fn(&mut WizardState);
        let wrong: [(ScanKind, Mistype); 4] = [
            (ScanKind::Discovery, |w| {
                w.discovery_max_requests = "1,000".into();
            }),
            (ScanKind::Crawl, |w| w.crawl_timeout_ms = "500ms".into()),
            (ScanKind::ParamDiscovery, |w| {
                w.param_batch_size = String::new();
            }),
            (ScanKind::Audit, |w| w.audit_max_requests = "1,000".into()),
        ];
        for (kind, mistype) in wrong {
            let mut w = form(kind);
            assert!(w.build_spec().is_ok(), "{kind:?}");
            mistype(&mut w);
            let why = w.build_spec().unwrap_err();
            assert!(why.contains("whole number"), "{kind:?}: {why}");
            // Another kind does not show the field, so it does not ask for it either.
            w.kind = ScanKind::Desync;
            assert!(w.build_spec().is_ok(), "{kind:?}");
        }
    }

    #[test]
    fn wizard_spec_building_and_validation_across_all_kinds() {
        // Crawl needs seeds
        let mut w = WizardState {
            kind: ScanKind::Crawl,
            ..WizardState::default()
        };
        assert!(w.build_spec().is_err());
        w.seeds_text = "https://target.test/".into();
        let spec = w.build_spec().unwrap();
        assert_eq!(spec.kind, ScanKind::Crawl);
        assert_eq!(spec.seeds, vec!["https://target.test/"]);

        // Desync needs at least one probe and timeout >= 1000
        let mut d = WizardState {
            kind: ScanKind::Desync,
            seeds_text: "http://127.0.0.1:9000/".into(),
            desync_cl_te: false,
            desync_te_cl: false,
            desync_cl_0: false,
            ..WizardState::default()
        };
        assert!(d.build_spec().is_err());
        d.desync_cl_te = true;
        d.desync_timeout_ms = "500".into();
        assert!(d.build_spec().is_err());
        d.desync_timeout_ms = "2000".into();
        assert!(d.build_spec().is_ok());

        // ParamDiscovery needs at least one location and valid batch size
        let mut p = WizardState {
            kind: ScanKind::ParamDiscovery,
            seeds_text: "http://127.0.0.1:9000/search".into(),
            param_query: false,
            param_headers: false,
            param_body: false,
            ..WizardState::default()
        };
        assert!(p.build_spec().is_err());
        p.param_query = true;
        p.param_batch_size = "256".into();
        assert!(p.build_spec().is_err());
        p.param_batch_size = "16".into();
        assert!(p.build_spec().is_ok());

        // API needs spec or targets and valid base URL
        let mut a = WizardState {
            kind: ScanKind::Api,
            ..WizardState::default()
        };
        assert!(a.build_spec().is_err());
        a.api_base_url = "ftp://invalid".into();
        a.api_spec_text =
            r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{}}"#.into();
        assert!(a.build_spec().is_err());
        a.api_base_url = "https://api.test".into();
        a.api_headers_text = "Authorization: Bearer tok".into();
        let api_spec = a.build_spec().unwrap();
        assert_eq!(
            api_spec.api.headers.get_joined("Authorization").as_deref(),
            Some("Bearer tok")
        );

        // Audit accepts traffic IDs or seed URLs
        let mut au = WizardState {
            kind: ScanKind::Audit,
            ..WizardState::default()
        };
        assert!(au.build_spec().is_err());
        au.traffic_ids_text = "#4, 7".into();
        let au_spec = au.build_spec().unwrap();
        assert_eq!(au_spec.traffic_ids, vec![4, 7]);
        assert!(validate_spec(&au_spec).is_ok());
    }

    #[test]
    fn api_spec_unsafe_methods_require_opt_in() -> Result<(), String> {
        let mut api = ApiOptions {
            spec: r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},
                "paths":{"/users/{id}":{"get":{},"delete":{}},"/users":{"post":{}}}}"#
                .into(),
            base_url: "http://127.0.0.1:9".into(),
            ..ApiOptions::default()
        };
        let held = api_spec_requests(&api)?;
        assert_eq!(held.requests.len(), 1);
        assert_eq!(held.requests[0].method, "GET");
        assert_eq!(held.unsafe_skipped.len(), 2);

        api.include_unsafe_methods = true;
        let all = api_spec_requests(&api)?;
        assert_eq!(all.requests.len(), 3);
        assert!(all.unsafe_skipped.is_empty());
        Ok(())
    }

    #[test]
    fn crawl_and_browser_targets_extract_forms_params_and_xhr() {
        let crawl = CrawlReport {
            discovered_urls: vec![
                "http://t/".into(),
                "http://t/about".into(),
                "http://t/item?id=1".into(),
            ],
            forms_discovered: vec![
                DiscoveredForm {
                    action_url: "http://t/login".into(),
                    method: "post".into(),
                    values: Vec::new(),
                    destroys: false,
                    field_names: vec!["user".into(), "pass word".into()],
                },
                DiscoveredForm {
                    action_url: "http://t/search?lang=en".into(),
                    method: "get".into(),
                    values: Vec::new(),
                    destroys: false,
                    field_names: vec!["q".into()],
                },
            ],
            ..CrawlReport::default()
        };
        let fast = requests_from_crawl(&crawl, &["http://t/".into()], false, false).requests;
        assert_eq!(fast.len(), 4);
        assert_eq!(fast[2].method, "POST");
        assert_eq!(fast[2].body, b"user=1&pass%20word=1");
        assert_eq!(
            requests_from_crawl(&crawl, &["http://t/".into()], true, false)
                .requests
                .len(),
            5
        );

        let browser = BrowserCrawlReport {
            pages: vec![
                CrawledPage {
                    url: "http://t/".into(),
                    title: "Home".into(),
                    depth: 0,
                    links: 1,
                },
                CrawledPage {
                    url: "http://t/items?page=2".into(),
                    title: "Items".into(),
                    depth: 1,
                    links: 0,
                },
            ],
            forms: vec![PageForm {
                action: "http://t/comment".into(),
                method: "POST".into(),
                fields: vec!["body".into()],
                values: Vec::new(),
                destroys: false,
            }],
            script_requests: vec![ScriptRequest {
                method: "POST".into(),
                url: "http://t/api/graphql".into(),
                headers: std::collections::BTreeMap::from([
                    (":authority".into(), "t".into()),
                    ("content-type".into(), "application/json".into()),
                ]),
                body: r#"{"query":"{me{id}}"}"#.into(),
                kind: "Fetch".into(),
                page_url: "http://t/".into(),
            }],
            ..BrowserCrawlReport::default()
        };
        let b_reqs = requests_from_browser_crawl(&browser, &["http://t/".into()]).requests;
        assert_eq!(b_reqs.len(), 4);
        assert_eq!(b_reqs[3].url, "http://t/api/graphql");
        assert!(!b_reqs[3].headers.contains(":authority"));
    }

    #[test]
    fn a_browser_crawl_never_replays_what_may_sign_out_or_delete() {
        const JSON: &str = "application/json";
        const FORM: &str = "application/x-www-form-urlencoded";
        const MULTIPART: &str = "multipart/form-data; boundary=x";
        let call = |method: &str, path: &str, headers: &[(&str, &str)], body: &str| ScriptRequest {
            method: method.into(),
            url: format!("http://t{path}"),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                .collect(),
            body: body.into(),
            kind: "Fetch".into(),
            page_url: "http://t/".into(),
        };
        let post = |path: &str, kind: &str, body: &str| {
            call("POST", path, &[("content-type", kind)], body)
        };
        let held = [
            call("DELETE", "/api/items/5", &[], ""),
            call(
                "POST",
                "/api/items/5",
                &[("X-HTTP-Method-Override", "DELETE")],
                "",
            ),
            call(
                "GET",
                "/api/items/5",
                &[("x-method-override", "delete")],
                "",
            ),
            post("/api/items/5", FORM, "_method=delete"),
            post(
                "/api/items/5",
                MULTIPART,
                "--x\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\ndelete\r\n--x--\r\n",
            ),
            call("POST", "/account/logout", &[], ""),
            call("GET", "/account/delete?id=1", &[], ""),
            post("/account", FORM, "action=remove"),
            call("POST", "/tai-khoan/x%C3%B3a", &[], ""),
            post("/api/items", JSON, r#"{"action":"delete","id":1}"#),
            post(
                "/api/items",
                JSON,
                r#"{"data":{"items":[{"operation":"removeItem"}]}}"#,
            ),
            post(
                "/api/rpc",
                JSON,
                r#"{"jsonrpc":"2.0","method":"user.signOut"}"#,
            ),
            post("/api/rpc", "text/plain", r#"{"command":"logout"}"#),
            post("/api/items", JSON, "{\"action\":\"xo\u{301}a\"}"),
            post(
                "/api/graphql",
                JSON,
                r#"{"query":"mutation { deleteUser(id: 1) { id } }"}"#,
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"query":"mutation SignOut { session { id } }"}"#,
            ),
            post(
                "/api/graphql",
                JSON,
                r#"[{"query":"{ me { id } }"},{"query":"mutation { a: save { id } b: resetPassword }"}]"#,
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"operationName":"DeleteUser","extensions":{}}"#,
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"operationName":"DeleteUser","query":null,"extensions":{}}"#,
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"operationName":"DeleteUser","query":"","extensions":{}}"#,
            ),
            post(
                "/api/graphql",
                FORM,
                "operationName=DeleteUser&extensions=%7B%7D",
            ),
            post("/api/graphql", FORM, "operationName=DeleteUser&query="),
            post("/api", JSON, r#"{"operation_name":"delete_user"}"#),
            post("/dns/zone/drop", FORM, "id=1"),
            post("/dns", JSON, r#"{"action":"zone_drop"}"#),
            post(
                "/api/graphql",
                JSON,
                r#"{"query":"mutation { dropZone(id: 1) }"}"#,
            ),
            post("/api", JSON, r#"{"OperationName":"DeleteUser"}"#),
            post(
                "/api/graphql?operationName=DeleteUser",
                JSON,
                r#"{"query":"mutation DeleteUser { deleteUser(id: 5) { id } }"}"#,
            ),
            call(
                "GET",
                "/api/graphql?operationName=DeleteUser&extensions=%7B%7D",
                &[],
                "",
            ),
            post(
                "/api/graphql",
                "application/graphql",
                "mutation { revokeToken }",
            ),
            call(
                "GET",
                "/api/graphql?query=mutation%7BdeleteUser%7D",
                &[],
                "",
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"query":"mutation { user { delete(id: 1) } }"}"#,
            ),
            post(
                "/api/items",
                JSON,
                r#"{"action":"delete_all_user_api_keys"}"#,
            ),
            post(
                "/api/rpc",
                JSON,
                r#"{"method":"admin.users.tokens.revoke_all"}"#,
            ),
            call("GET", "/home?logout=1", &[], ""),
            call("GET", "/home?logout", &[], ""),
            call("GET", "/index?route=account/logout", &[], ""),
            call("GET", "/items?intent=delete", &[], ""),
            call("GET", "/items?actionType=delete", &[], ""),
            call("GET", "/items?bulk_action=delete", &[], ""),
        ];
        let audited = [
            call("GET", "/items?deleted=false", &[], ""),
            call("GET", "/items?sort=deleted_at", &[], ""),
            call("GET", "/api/GetDropDownList", &[], ""),
            call("GET", "/api/drop-down/countries", &[], ""),
            post("/drag-and-drop/upload", JSON, "{}"),
            post(
                "/api/graphql",
                JSON,
                r#"{"query":"mutation { saveNote { canDelete deletedAt dropDown } }"}"#,
            ),
            post(
                "/api/notes",
                JSON,
                r#"{"action":"save the draft then delete nothing"}"#,
            ),
            post(
                "/api/search",
                JSON,
                r#"{"query":"how to delete an account"}"#,
            ),
            post("/api/search", FORM, "q=delete&sort=removed"),
            post(
                "/api/notes",
                JSON,
                r#"{"action":"save","title":"delete","body":"log out"}"#,
            ),
            post(
                "/api/notes",
                JSON,
                r#"{"task":"remember to delete the old files today"}"#,
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"query":"{ deletedItems { id } }"}"#,
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"operationName":"RemovedList","query":"query RemovedList { items }"}"#,
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"operationName":"GetRemoveMemberDialog","query":"query GetRemoveMemberDialog { members }"}"#,
            ),
            post(
                "/api/graphql",
                FORM,
                "operationName=GetRemoveMemberDialog&query=query+GetRemoveMemberDialog+%7B+members+%7D",
            ),
            post(
                "/api/graphql?operationName=GetRemoveMemberDialog",
                JSON,
                r#"{"query":"query GetRemoveMemberDialog { members }"}"#,
            ),
            call(
                "GET",
                "/api/graphql?operationName=GetRemoveMemberDialog&query=%7B+members+%7D",
                &[],
                "",
            ),
            post(
                "/api/graphql",
                JSON,
                r#"{"query":"mutation { saveNote(text: \"delete\") }"}"#,
            ),
            call("GET", "/img/remove.png?v=1", &[], ""),
        ];
        let page = |url: &str| CrawledPage {
            url: url.into(),
            title: String::new(),
            depth: 0,
            links: 0,
        };
        let report = BrowserCrawlReport {
            pages: vec![page("http://t/logout?next=1"), page("http://t/list?page=2")],
            script_requests: held.iter().chain(&audited).cloned().collect(),
            ..BrowserCrawlReport::default()
        };

        let targets = requests_from_browser_crawl(&report, &[]);
        let sent: Vec<(&str, &str, &[u8])> = targets
            .requests
            .iter()
            .map(|r| (r.method.as_str(), r.url.as_str(), r.body.as_slice()))
            .collect();
        let mut expected = vec![("GET", "http://t/list?page=2", b"".as_slice())];
        expected.extend(
            audited
                .iter()
                .map(|r| (r.method.as_str(), r.url.as_str(), r.body.as_bytes())),
        );
        assert_eq!(sent, expected);
        assert_eq!(targets.held.len(), held.len() + 1);
        assert!(
            targets
                .held
                .iter()
                .all(|(_, why)| *why == proxy::scan_report::UntestedReason::RequestDestroys)
        );
    }

    #[test]
    fn a_crawled_address_that_may_sign_out_or_delete_is_not_audited() {
        let crawl = CrawlReport {
            discovered_urls: vec![
                "http://t/account/delete?id=1".into(),
                "http://t/x?cmd=logout".into(),
                "http://t/item?id=1".into(),
            ],
            ..CrawlReport::default()
        };
        let targets = requests_from_crawl(&crawl, &["http://t/signout".into()], false, false);
        let sent: Vec<&str> = targets.requests.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(sent, ["http://t/item?id=1"]);
        assert_eq!(targets.held.len(), 3);
    }

    #[test]
    fn a_crawled_form_is_sent_with_the_values_it_came_with() {
        let crawl = CrawlReport {
            forms_discovered: vec![DiscoveredForm {
                action_url: "http://t/comment".into(),
                method: "POST".into(),
                field_names: vec!["_token".into(), "body".into()],
                values: vec![("_token".into(), "a+b=".into())],
                destroys: false,
            }],
            ..CrawlReport::default()
        };
        let requests = requests_from_crawl(&crawl, &[], false, false).requests;
        assert_eq!(requests[0].body, b"_token=a%2Bb%3D&body=1");
    }

    #[tokio::test]
    async fn a_scan_never_submits_a_form_that_deletes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let deletes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let posts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (counted, other) = (Arc::clone(&deletes), Arc::clone(&posts));
        let server = tokio::spawn(async move {
            let page = "<form method=post action=/items/5/remove><input name=why></form>\
                <form method=post action=/items/6><input type=hidden name=_method value=DELETE>\
                <input name=why></form>\
                <form method=post action=/account><input name=why><button>Delete account</button></form>\
                <form method=post action=/comment><input name=body></form>";
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /comment") {
                    other.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                } else if req.starts_with("POST ") {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let (deps, _dir) = test_deps(ScopePolicy::new(vec![], vec![], true));
        let reg = Arc::new(ScanRegistry::new());
        let mut spec = ScanTaskSpec::default_for(ScanKind::CrawlAndAudit);
        spec.name = "Delete forms".into();
        spec.seeds = vec![format!("http://{addr}/")];
        spec.crawl.respect_robots_txt = false;
        spec.audit.checks = vec![proxy::active::CheckId::XssReflected];
        spec.audit.test_headers.clear();
        let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
        run_task_in_registry(Arc::clone(&reg), None, deps, id, spec, Vec::new(), control).await;
        server.abort();

        assert_eq!(deletes.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(posts.load(std::sync::atomic::Ordering::SeqCst) > 0);
        let detail = reg.get(id).unwrap();
        assert_eq!(
            detail
                .untested
                .count(proxy::scan_report::UntestedReason::FormDestroys),
            3
        );
    }

    #[test]
    fn the_log_names_the_requests_that_may_have_saved_the_crawls_test_value() {
        let reg = ScanRegistry::new();
        let mut spec = ScanTaskSpec::default_for(ScanKind::BrowserCrawlAndAudit);
        spec.seeds = vec!["http://t/".into()];
        let (id, _, _) = reg.insert_task(spec).unwrap();
        let marked = |method: &str, url: &str, body_unread| MarkedRequest {
            method: method.into(),
            url: url.into(),
            body_unread,
        };
        let report = BrowserCrawlReport {
            marked_requests: vec![
                marked("POST", "http://t/save", false),
                marked("PUT", "http://t/upload", true),
            ],
            marked_requests_unlisted: 7,
            second_visits: 2,
            ..BrowserCrawlReport::default()
        };
        let lines = |report: &BrowserCrawlReport| {
            let before = reg.get(id).unwrap().log.len();
            reg.update(id, |e| log_marked_requests(e, report));
            reg.get(id).unwrap().log.split_off(before)
        };
        let said = lines(&report);
        assert!(said[2].message.ends_with("POST http://t/save"), "{said:?}");
        assert!(
            said[3].message.contains("PUT http://t/upload (not sure"),
            "{said:?}"
        );
        assert!(said[4].message.contains("7 more"), "{said:?}");
        // What cannot be seen is said when nothing was.
        let unseen = lines(&BrowserCrawlReport {
            second_visits: 2,
            ..BrowserCrawlReport::default()
        });
        assert_eq!(unseen.len(), 1);
        assert_eq!(unseen[0].message, said[0].message);
        assert!(unseen[0].message.contains("WebSocket"), "{unseen:?}");
        // What may have been saved is no request for the audit to send again.
        assert!(
            requests_from_browser_crawl(&report, &[])
                .requests
                .is_empty()
        );
        assert!(lines(&BrowserCrawlReport::default()).is_empty());
    }

    #[test]
    fn registry_enforces_state_transitions_task_cap_and_log_cap() {
        let reg = ScanRegistry::new();
        let mut spec = ScanTaskSpec::default_for(ScanKind::Crawl);
        spec.seeds = vec!["http://127.0.0.1/".into()];
        let (id, summary, control) = reg.insert_task(spec.clone()).unwrap();
        assert_eq!(summary.state, ScanState::Crawling);

        // Pause -> Resume -> Rename -> Stop -> Delete
        let paused = reg.control(Some(id), ScanControlAction::Pause);
        assert_eq!(paused.len(), 1);
        assert_eq!(paused[0].state, ScanState::Paused);
        assert!(control.is_paused());

        let resumed = reg.control(Some(id), ScanControlAction::Resume);
        assert_eq!(resumed[0].state, ScanState::Crawling);
        assert!(!control.is_paused());

        let renamed = reg.rename(id, "  My Crawl  ").unwrap();
        assert_eq!(renamed.name, "My Crawl");

        // Log cap at MAX_LOG_LINES
        reg.update(id, |e| {
            for i in 0..(MAX_LOG_LINES + 25) {
                e.log("info", format!("line {i}"));
            }
        });
        let detail = reg.get(id).unwrap();
        assert_eq!(detail.log.len(), MAX_LOG_LINES);
        assert_eq!(detail.log[0].message, "line 25");

        let _ = reg.control(Some(id), ScanControlAction::Stop);
        assert!(control.is_stopped());

        assert!(reg.delete(id));
        assert!(reg.get(id).is_none());

        // Task cap: fill 64 running tasks -> 65th fails; mark oldest finished -> 65th succeeds and evicts oldest
        let mut first_id = 0;
        for i in 0..MAX_TASKS {
            let (tid, _, _) = reg.insert_task(spec.clone()).unwrap();
            if i == 0 {
                first_id = tid;
            }
        }
        assert!(reg.insert_task(spec.clone()).is_err());
        reg.update(first_id, |e| {
            e.running = false;
            e.summary.state = ScanState::Finished;
        });
        let (new_id, _, _) = reg.insert_task(spec).unwrap();
        assert!(reg.get(first_id).is_none());
        assert!(reg.get(new_id).is_some());
    }

    #[tokio::test]
    async fn real_crawl_and_discovery_tasks_run_end_to_end_against_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, content_type, body) = match path {
                        "/" => (
                            "200 OK",
                            "text/html",
                            "<html><body><a href=\"/about\">About</a><form method=\"POST\" action=\"/submit\"><input name=\"q\"></form></body></html>",
                        ),
                        "/about" => (
                            "200 OK",
                            "text/html",
                            "<html><body>About page</body></html>",
                        ),
                        "/secret" => ("200 OK", "text/plain", "found-secret-endpoint"),
                        _ => ("404 Not Found", "text/plain", "not found"),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let policy = ScopePolicy::new(vec![], vec![], true);
        let (deps, dir) = test_deps(policy);
        let reg = Arc::new(ScanRegistry::new());

        // 1. Real Crawl task
        let mut crawl_spec = ScanTaskSpec::default_for(ScanKind::Crawl);
        crawl_spec.name = "Loopback Crawl".into();
        crawl_spec.seeds = vec![format!("http://{addr}/")];
        crawl_spec.crawl.max_depth = 2;
        crawl_spec.crawl.max_pages = 10;
        crawl_spec.crawl.respect_robots_txt = false;
        let (cid, _, c_ctrl) = reg.insert_task(crawl_spec.clone()).unwrap();
        run_task_in_registry(
            Arc::clone(&reg),
            None,
            deps.clone(),
            cid,
            crawl_spec,
            Vec::new(),
            c_ctrl,
        )
        .await;
        let crawl_detail = reg.get(cid).unwrap();
        assert_eq!(crawl_detail.summary.state, ScanState::Finished);
        assert!(crawl_detail.summary.pages_crawled >= 2);
        let report = crawl_detail.crawl.as_ref().unwrap();
        assert!(report.discovered_urls.iter().any(|u| u.ends_with("/about")));
        assert_eq!(report.forms_discovered.len(), 1);

        // 2. Real Content Discovery task
        let mut disc_spec = ScanTaskSpec::default_for(ScanKind::Discovery);
        disc_spec.name = "Loopback Discovery".into();
        disc_spec.seeds = vec![format!("http://{addr}/")];
        disc_spec.discovery.wordlist =
            WordSource::Words(vec!["secret".into(), "missing-path".into()]);
        disc_spec.discovery.max_depth = 0;
        disc_spec.discovery.concurrency = 2;
        let (did, _, d_ctrl) = reg.insert_task(disc_spec.clone()).unwrap();
        run_task_in_registry(
            Arc::clone(&reg),
            None,
            deps.clone(),
            did,
            disc_spec,
            Vec::new(),
            d_ctrl,
        )
        .await;
        let disc_detail = reg.get(did).unwrap();
        assert_eq!(disc_detail.summary.state, ScanState::Finished);
        assert_eq!(disc_detail.summary.paths_found, 1);
        assert!(
            disc_detail
                .discovered
                .iter()
                .any(|p| p.url.ends_with("/secret") && p.shape.status == 200)
        );

        // 3. Enabled active YAML template helper loads cleanly from workspace store
        assert!(enabled_active_checks(&deps.store).0.is_empty());

        let active_yaml = proxy::templates::sample_active_template_yaml();
        deps.store
            .upsert_audit_template(&domain::AuditTemplateRecord {
                id: "tpl-active-test".into(),
                name: "Sample Active Check".into(),
                severity: "medium".into(),
                enabled: true,
                yaml_text: active_yaml.into(),
                updated_at_ms: 1,
            })
            .unwrap();
        assert_eq!(enabled_active_checks(&deps.store).0.len(), 1);

        // 4. Real Active Audit + Desync tasks run through operator scope & pacer
        let mut audit_spec = ScanTaskSpec::default_for(ScanKind::Audit);
        audit_spec.name = "Loopback Active Audit".into();
        audit_spec.seeds = vec![format!("http://{addr}/about?q=hello")];
        audit_spec.audit.checks = vec![proxy::active::CheckId::XssReflected];
        audit_spec.audit.test_headers.clear();
        audit_spec.audit.max_requests = 10;
        let (aid, _, a_ctrl) = reg.insert_task(audit_spec.clone()).unwrap();
        run_task_in_registry(
            Arc::clone(&reg),
            None,
            deps.clone(),
            aid,
            audit_spec,
            Vec::new(),
            a_ctrl,
        )
        .await;
        let audit_detail = reg.get(aid).unwrap();
        assert_eq!(audit_detail.summary.state, ScanState::Finished);
        assert!(audit_detail.summary.requests_sent > 0);
        assert!(
            audit_detail
                .log
                .iter()
                .any(|l| l.message.contains("1 custom template(s)"))
        );

        let mut desync_spec = ScanTaskSpec::default_for(ScanKind::Desync);
        desync_spec.name = "Loopback Desync".into();
        desync_spec.seeds = vec![format!("http://{addr}/about")];
        desync_spec.desync.timeout_ms = 1_500;
        desync_spec.desync.probe_cl_te = false;
        desync_spec.desync.probe_te_cl = false;
        desync_spec.desync.probe_cl_0 = true;
        let (dsid, _, ds_ctrl) = reg.insert_task(desync_spec.clone()).unwrap();
        run_task_in_registry(
            Arc::clone(&reg),
            None,
            deps.clone(),
            dsid,
            desync_spec,
            Vec::new(),
            ds_ctrl,
        )
        .await;
        let desync_detail = reg.get(dsid).unwrap();
        assert_eq!(desync_detail.summary.state, ScanState::Finished);
        assert_eq!(desync_detail.summary.items_done, 1);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn presets_round_trip_and_a_hand_edit_is_custom() {
        use super::model::{LIGHT_CHECKS, ScanKind};
        use super::wizard::{Preset, WizardState};
        use proxy::active::CheckId;

        let mut w = WizardState {
            kind: ScanKind::Crawl,
            ..WizardState::default()
        };
        assert_eq!(
            w.preset(),
            Some(Preset::Passive),
            "a plain crawl sends nothing"
        );

        w.apply_preset(Preset::Light);
        assert_eq!(w.kind, ScanKind::CrawlAndAudit);
        assert_eq!(w.audit_checks, LIGHT_CHECKS.to_vec());
        assert_eq!(w.preset(), Some(Preset::Light));

        w.apply_preset(Preset::Full);
        assert_eq!(w.audit_checks.len(), CheckId::ALL.len());
        assert_eq!(w.preset(), Some(Preset::Full));

        w.audit_checks.retain(|c| *c != CheckId::SqlError);
        assert_eq!(w.preset(), None, "one check off is a custom selection");

        w.apply_preset(Preset::Passive);
        assert_eq!(w.kind, ScanKind::Crawl);
        assert_eq!(w.preset(), Some(Preset::Passive));

        let audit = WizardState {
            kind: ScanKind::Audit,
            ..WizardState::default()
        };
        assert!(
            !audit.presets().contains(&Preset::Passive),
            "an audit of recorded traffic has no passive variant"
        );
    }

    fn held(response: Option<&str>) -> crate::panes::message::Message {
        crate::panes::message::Message::from_raw(
            "https://shop.test/cart?x=1",
            "POST /cart?x=1 HTTP/1.1\r\nHost: shop.test\r\nCookie: a=1\r\nContent-Length: 3\r\n\r\nq=1"
                .to_string(),
            response.map(str::to_string),
            "Repeater",
        )
    }

    #[test]
    fn a_message_scan_uses_its_record_or_its_raw_request() {
        let mut recorded = held(None);
        recorded.record = Some(42);
        let spec = super::message_spec(&recorded, false).unwrap();
        assert_eq!(
            (spec.kind, spec.traffic_ids.as_slice()),
            (ScanKind::Passive, &[42][..])
        );
        assert!(validate_spec(&spec).is_ok());

        let spec = super::message_spec(&held(None), true).unwrap();
        assert_eq!(spec.kind, ScanKind::Audit);
        let req = &spec.requests[0];
        assert_eq!(
            (req.method.as_str(), req.url.as_str()),
            ("POST", "https://shop.test/cart?x=1")
        );
        assert_eq!(req.body, b"q=1");
        assert_eq!(req.headers.get("cookie"), Some("a=1"));
        assert_eq!(req.headers.get("host"), None);
        assert_eq!(req.headers.get("content-length"), None);
        assert!(validate_spec(&spec).is_ok());

        // Intercept gives the bytes of a body that is not text.
        let mut binary = held(None);
        binary.request_body = Some(vec![0x00, 0xff, 0xfe]);
        let spec = super::message_spec(&binary, true).unwrap();
        assert_eq!(spec.requests[0].body, [0x00, 0xff, 0xfe]);

        // A passive scan reads the response: a held message without one has nothing to read.
        assert!(super::message_spec(&held(None), false).is_err());
    }

    #[tokio::test]
    async fn a_passive_scan_of_a_held_message_sends_nothing_and_stores_its_alerts() {
        let (deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], false));
        let reg = Arc::new(ScanRegistry::new());
        let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.1\r\nX-Powered-By: PHP/5.6\r\n\r\n<html>hi</html>";
        let spec = super::message_spec(&held(Some(response)), false).unwrap();
        let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
        run_task_in_registry(
            Arc::clone(&reg),
            None,
            deps.clone(),
            id,
            spec,
            Vec::new(),
            control,
        )
        .await;
        let detail = reg.get(id).unwrap();
        assert_eq!(detail.summary.state, ScanState::Finished);
        assert_eq!(detail.summary.requests_sent, 0);
        let counted: usize = detail.summary.issue_counts.values().sum();
        assert!(counted > 0, "{:?}", detail.log);
        // The store keeps one alert per rule and place (it ignores repeats).
        let stored = deps.store.list_passive_alerts(100).unwrap();
        assert!(!stored.is_empty() && stored.len() <= counted, "{stored:?}");
        assert!(
            stored
                .iter()
                .all(|a| a.host == "shop.test" && a.path == "/cart?x=1")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn what_a_scan_cannot_save_or_read_from_the_workspace_is_said() {
        let (mut deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], false));
        let db = dir.join("workspace.sqlite");
        deps.store = WorkspaceStore::open(&db).unwrap();
        deps.store
            .upsert_audit_template(&domain::AuditTemplateRecord {
                id: "broken".into(),
                name: "Broken check".into(),
                severity: "low".into(),
                enabled: true,
                yaml_text: "id: [".into(),
                updated_at_ms: 1,
            })
            .unwrap();
        let (checks, skipped) = enabled_active_checks(&deps.store);
        assert!(checks.is_empty());
        assert!(skipped[0].contains("Broken check"), "{skipped:?}");
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute_batch("DROP TABLE audit_templates; DROP TABLE passive_alerts;")
            .unwrap();

        let reg = Arc::new(ScanRegistry::new());
        let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.1\r\n\r\n<html>hi</html>";
        let spec = super::message_spec(&held(Some(response)), false).unwrap();
        let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
        run_task_in_registry(
            Arc::clone(&reg),
            None,
            deps.clone(),
            id,
            spec,
            Vec::new(),
            control,
        )
        .await;
        let detail = reg.get(id).unwrap();
        assert_eq!(detail.summary.state, ScanState::Failed);
        for (level, words) in [
            ("warn", "Custom checks were left out"),
            ("error", "could not be saved"),
        ] {
            let said = detail
                .log
                .iter()
                .any(|line| line.level == level && line.message.contains(words));
            assert!(said, "{words}: {:?}", detail.log);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A server that answers each request with `answer(request line, whole request)`, and keeps
    /// the request lines.
    async fn lab(
        mut answer: impl FnMut(&str, &str) -> (u16, String, String) + Send + 'static,
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = raw.lines().next().unwrap_or_default().to_string();
                let (status, headers, body) = answer(&line, &raw);
                kept.lock().unwrap().push(line);
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\n{headers}content-length: {}\r\nconnection: \
                             close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        (addr, seen)
    }

    fn times(seen: &std::sync::Mutex<Vec<String>>, start: &str) -> usize {
        let seen = seen.lock().unwrap();
        seen.iter().filter(|line| line.starts_with(start)).count()
    }

    /// Whether the check page turns this request away: it wants the session.
    fn turned_away(line: &str, raw: &str) -> bool {
        line.starts_with("GET /me") && !raw.contains("sid=1")
    }

    /// The login "alice" of the server at `addr`.
    fn save_login(deps: &ScanDeps, addr: std::net::SocketAddr) {
        let rule: proxy::session_rules::SessionRule = serde_json::from_value(serde_json::json!({
            "id": "r-lab",
            "name": "lab login",
            "enabled": true,
            "tools": ["scanner"],
            "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{
                    "method": "POST",
                    "url": format!("http://{addr}/login"),
                    "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                    "body": "user=alice&password=pw",
                    "extractor": { "kind": "set_cookie_only" }
                }],
                "check": {
                    "invalid_statuses": [401],
                    "invalid_body_regex": "",
                    "sign_in_redirect": true,
                    "page": { "url": format!("http://{addr}/me"), "holds": "signed in" }
                },
                "account": "alice",
                "hosts": [format!("http://{addr}")]
            }]
        }))
        .unwrap();
        proxy::session_rules::save_session_rules(&deps.store, &[rule]).unwrap();
    }

    /// A task of `kind` as "alice" from `/`, with one request a person chose.
    fn as_alice(
        kind: ScanKind,
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
    ) -> ScanTaskSpec {
        let mut spec = ScanTaskSpec {
            seeds: vec![format!("http://{addr}/")],
            requests: vec![proxy::active::AuditRequest {
                method: method.into(),
                url: format!("http://{addr}{path}"),
                headers: domain::HeaderList::new(),
                body: Vec::new(),
            }],
            account: Some("alice".into()),
            ..ScanTaskSpec::default_for(kind)
        };
        spec.audit.checks = vec![proxy::active::CheckId::XssReflected];
        spec.audit.test_headers = Vec::new();
        spec
    }

    async fn run(deps: ScanDeps, spec: ScanTaskSpec) -> super::model::ScanTaskDetail {
        let reg = Arc::new(ScanRegistry::new());
        let (id, _, control) = reg.insert_task(spec.clone()).unwrap();
        run_task_in_registry(Arc::clone(&reg), None, deps, id, spec, Vec::new(), control).await;
        reg.get(id).unwrap()
    }

    fn local_deps(addr: std::net::SocketAddr) -> (ScanDeps, std::path::PathBuf) {
        let (deps, dir) = test_deps(ScopePolicy::new(vec![addr.to_string()], vec![], true));
        save_login(&deps, addr);
        (deps, dir)
    }

    #[tokio::test]
    async fn a_crawl_that_ends_signed_out_is_incomplete_and_no_audit_follows() {
        for kind in [ScanKind::Crawl, ScanKind::CrawlAndAudit] {
            // Every password is wrong, and nothing is public.
            let (addr, seen) = lab(|_, _| (401, String::new(), String::new())).await;
            let (deps, dir) = local_deps(addr);
            let spec = as_alice(kind, addr, "GET", "/item?q=1");
            // Another kind of scan would send as nobody.
            let other = ScanTaskSpec {
                kind: ScanKind::Discovery,
                ..spec.clone()
            };
            assert!(validate_spec(&other).is_err());
            assert!(validate_spec(&spec).is_ok());

            let detail = run(deps, spec).await;

            assert_eq!(detail.summary.state, ScanState::Incomplete, "{detail:?}");
            // The audit would have asked for the login again.
            assert_eq!(times(&seen, "POST /login"), 1);
            assert!(!seen.lock().unwrap().iter().any(|l| l.contains("/item")));
            // The requests the audit would have sent are listed; a crawl alone has none.
            let listed = detail
                .untested
                .count(proxy::scan_report::UntestedReason::SignInFailed);
            assert_eq!(listed > 0, kind == ScanKind::CrawlAndAudit, "{detail:?}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn a_form_the_crawl_found_is_not_submitted_as_an_account() {
        let (addr, seen) = lab(|line, raw| {
            if turned_away(line, raw) {
                return (401, String::new(), String::new());
            }
            let body = if line.starts_with("GET / ") {
                "<form method=post action=/settings/password>\
                 <input name=password><input name=confirm></form>\
                 <form method=delete action=/address><input name=id></form>\
                 <form action=/search><input name=q></form>"
            } else {
                "signed in"
            };
            let headers = "content-type: text/html\r\nset-cookie: sid=1; Path=/\r\n";
            (200, headers.to_string(), body.to_string())
        })
        .await;
        let (deps, dir) = local_deps(addr);

        // A POST a person chose is theirs to send.
        let spec = as_alice(ScanKind::CrawlAndAudit, addr, "POST", "/chosen?x=1");
        let detail = run(deps, spec).await;

        assert_eq!(times(&seen, "POST /settings/password"), 0, "{seen:?}");
        assert_eq!(times(&seen, "GET /address?"), 0, "{seen:?}");
        assert!(times(&seen, "GET /search?q=") > 0, "{seen:?}");
        assert!(times(&seen, "POST /chosen") > 0, "{seen:?}");
        assert_eq!(
            detail
                .untested
                .count(proxy::scan_report::UntestedReason::FormAsAccount),
            1,
            "{detail:?}"
        );
        // The DELETE form is left out whoever sends it.
        assert_eq!(
            detail
                .untested
                .count(proxy::scan_report::UntestedReason::FormDestroys),
            1
        );
        assert_eq!(detail.summary.state, ScanState::Incomplete);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_crawl_that_history_cannot_record_fails_the_task_and_no_audit_follows() {
        use std::os::unix::fs::PermissionsExt;

        let (deps, dir) = test_deps(ScopePolicy::new(vec![], vec![], true));
        let blobs = dir.join("blobs");
        let locked = blobs.clone();
        // History takes no body from the first page on.
        let (addr, seen) = lab(move |line, raw| {
            if turned_away(line, raw) {
                return (401, String::new(), String::new());
            }
            if line.starts_with("GET / ") {
                std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
            }
            let headers = "set-cookie: sid=1; Path=/\r\n".to_string();
            (200, headers, format!("signed in: {line}"))
        })
        .await;
        save_login(&deps, addr);
        let deps = ScanDeps {
            scope: Arc::new(Mutex::new(ScopePolicy::new(
                vec![addr.to_string()],
                vec![],
                true,
            ))),
            ..deps
        };

        let detail = run(
            deps,
            as_alice(ScanKind::CrawlAndAudit, addr, "GET", "/item?q=1"),
        )
        .await;

        assert_eq!(detail.summary.state, ScanState::Failed, "{detail:?}");
        let error = detail.summary.error.clone().unwrap_or_default();
        assert!(error.contains("History could not record"), "{error}");
        assert_eq!(times(&seen, "GET /item"), 0, "{seen:?}");
        assert!(
            detail
                .untested
                .count(proxy::scan_report::UntestedReason::Stopped)
                > 0,
            "{detail:?}"
        );
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_crawl_and_its_audit_share_one_limit_of_sign_ins() {
        // The session ends once on /a, and on every request for /b.
        let (mut sessions, mut live, mut ended) = (0, 0, false);
        let (addr, seen) = lab(move |line, raw| {
            if line.starts_with("POST /login") {
                sessions += 1;
                live = sessions;
                let cookie = format!("set-cookie: sid={live}; Path=/\r\n");
                return (200, cookie, String::new());
            }
            let ends = line.starts_with("GET /b") || (line.starts_with("GET /a ") && !ended);
            if ends {
                ended |= line.starts_with("GET /a ");
                live = 0;
            }
            if live > 0 && raw.contains(&format!("sid={live}")) {
                let body = if line.starts_with("GET / ") {
                    "signed in <a href=/a>a</a>"
                } else {
                    "signed in"
                };
                (200, "content-type: text/html\r\n".into(), body.into())
            } else {
                (401, String::new(), String::new())
            }
        })
        .await;
        let (deps, dir) = local_deps(addr);

        run(
            deps,
            as_alice(ScanKind::CrawlAndAudit, addr, "GET", "/b?q=1"),
        )
        .await;

        assert!(times(&seen, "GET /b") > 0, "{seen:?}");
        assert_eq!(times(&seen, "POST /login"), 3, "{seen:?}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

//! Scans pane: manages crawl, active audit, content discovery, API schema, HTTP desync,
//! headless browser crawl, and hidden parameter discovery tasks backed by `penta-proxy`.

mod detail;
mod host;
pub(crate) use host::ScanRegistry;
mod model;
mod wizard;

use weft::kit::{MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, el, row, wrap_row};

use crate::App;
use crate::host::Detail;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, color, space, text as role, text_w};

use model::{
    DetailTab, SEVERITIES, ScanControlAction, ScanState, ScanTaskDetail, ScanTaskSummary,
    ScanUiEvent, SelectedFinding, TaskFilter, filter_tasks, issue_total, severity_short_prefix,
    severity_tone, state_tone, upsert_task,
};
use wizard::WizardState;

#[derive(Default)]
pub struct State {
    pub tasks: Vec<ScanTaskSummary>,
    pub selected_id: Option<u64>,
    pub detail: Option<ScanTaskDetail>,
    pub detail_tab: DetailTab,
    pub detail_tabs_open: bool,
    pub selected_finding: Option<SelectedFinding>,
    pub proof_detail: Option<Detail>,
    pub proof_error: Option<String>,
    pub filter: TaskFilter,
    pub filter_open: bool,
    pub filter_query: String,
    pub wizard_open: bool,
    pub wizard: WizardState,
    pub renaming: Option<(u64, String)>,
}

pub fn opened(app: &mut App, _act: &mut Act) {
    refresh_tasks(app);
    wizard::refresh_oast_status(app);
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
            app.scans.proof_detail = None;
            app.scans.proof_error = None;
        }
    }
}

pub(crate) fn on_task_event(app: &mut App, event: ScanUiEvent) {
    match event {
        ScanUiEvent::Updated { task } => {
            let task_id = task.id;
            // A task of a workspace that was switched away still reports until it stops.
            let Some(host) = app.host.as_ref().filter(|h| h.has_scan_task(task_id)) else {
                return;
            };
            if app.scans.selected_id == Some(task_id) {
                app.scans.detail = host.get_scan_task(task_id);
            }
            upsert_task(&mut app.scans.tasks, task);
        }
        ScanUiEvent::Removed { task_id } => {
            app.scans.tasks.retain(|t| t.id != task_id);
            if app.scans.selected_id == Some(task_id) {
                app.scans.selected_id = None;
                app.scans.detail = None;
                app.scans.selected_finding = None;
                app.scans.proof_detail = None;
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
    if app.scans.selected_id != Some(task_id) {
        app.scans.selected_id = Some(task_id);
        app.scans.selected_finding = None;
        app.scans.proof_detail = None;
        app.scans.proof_error = None;
    }
    if let Some(host) = app.host.as_ref() {
        app.scans.detail = host.get_scan_task(task_id);
    }
}

pub fn open_wizard(app: &mut App) {
    app.scans.wizard_open = true;
    app.scans.renaming = None;
    wizard::refresh_oast_status(app);
}

pub fn start_from_wizard(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    let spec = match app.scans.wizard.build_spec() {
        Ok(s) => s,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let ui = app.ui.clone();
    match host.start_scan_task(spec, ui) {
        Ok(id) => {
            app.scans.wizard_open = false;
            app.scans.tasks = host.list_scan_tasks();
            select_task(app, id);
            app.toast(Tone::Success, format!("Started scan #{id}."));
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
        app.scans.proof_detail = None;
        app.scans.proof_error = None;
    }
}

pub fn rerun_task(app: &mut App, task_id: u64) {
    let Some(host) = app.host.clone() else {
        return;
    };
    match host.rerun_scan_task(task_id, app.ui.clone()) {
        Ok(new_id) => {
            app.scans.tasks = host.list_scan_tasks();
            select_task(app, new_id);
            app.toast(Tone::Success, format!("Started scan #{new_id}."));
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
}

fn button_w(t: &weft::Theme, label: &str) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label) + 2.0 * space::MD + space::XS
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Scans);
    let size = Size::of(width);
    let s = &app.scans;

    let any_running = s.tasks.iter().any(|task| task.state.is_running());
    let filter_idx = TaskFilter::ALL
        .iter()
        .position(|&f| f == s.filter)
        .unwrap_or(0);
    let filter_labels = TaskFilter::ALL.map(TaskFilter::label);
    let full_filter_w: f32 = filter_labels
        .iter()
        .map(|l| text_w(tk.text.label.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + space::SM;
    let filter_size = if width < 560.0 { Size::Compact } else { size };
    let filter_w = if filter_size == Size::Compact {
        112.0
    } else {
        full_filter_w
    };

    let filter_seg = ui::segmented("scans-filter-state", "Filter scan tasks", filter_labels)
        .selected(Some(filter_idx))
        .on_select(|app: &mut App, _, i| {
            app.scans.filter_open = false;
            if let Some(&f) = TaskFilter::ALL.get(i) {
                app.scans.filter = f;
            }
        })
        .fold(filter_size, s.filter_open, |app: &mut App, open| {
            app.scans.filter_open = open;
        })
        .build(cx);

    let new_kind = if s.wizard_open {
        Kind::Quiet
    } else {
        Kind::Primary
    };
    let new_btn = ui::button(cx, "scans-new", "New Scan", new_kind)
        .icon(Builtin::Plus)
        .on_press(|app: &mut App, _| open_wizard(app))
        .build(cx);

    let pause_all_btn = ui::button(cx, "scans-pause-all", "Pause All", Kind::Quiet)
        .disabled(!any_running)
        .on_press(|app: &mut App, _| control_task(app, None, ScanControlAction::Pause))
        .build(cx);
    let resume_all_btn = ui::button(cx, "scans-resume-all", "Resume All", Kind::Quiet)
        .disabled(!any_running)
        .on_press(|app: &mut App, _| control_task(app, None, ScanControlAction::Resume))
        .build(cx);
    let stop_all_btn = ui::button(cx, "scans-stop-all", "Stop All", Kind::Danger)
        .disabled(!any_running)
        .on_press(|app: &mut App, _| control_task(app, None, ScanControlAction::Stop))
        .build(cx);
    let refresh_btn = ui::icon_button(cx, "scans-refresh", "Refresh", Builtin::Refresh)
        .on_press(|app: &mut App, _| {
            refresh_tasks(app);
            wizard::refresh_oast_status(app);
        })
        .build(cx);

    let toolbar = ui::toolbar("scans-toolbar", width)
        .start(Item::new(filter_seg, filter_w))
        .start(Item::new(
            new_btn,
            button_w(t, "New Scan") + tk.icon + space::XS,
        ))
        .end(
            Item::new(pause_all_btn, button_w(t, "Pause All")).fold(
                2,
                MenuOption::new("Pause All")
                    .disabled(!any_running)
                    .on_press(|app, _| control_task(app, None, ScanControlAction::Pause)),
            ),
        )
        .end(
            Item::new(resume_all_btn, button_w(t, "Resume All")).fold(
                1,
                MenuOption::new("Resume All")
                    .disabled(!any_running)
                    .on_press(|app, _| control_task(app, None, ScanControlAction::Resume)),
            ),
        )
        .end(
            Item::new(stop_all_btn, button_w(t, "Stop All")).fold(
                3,
                MenuOption::new("Stop All")
                    .disabled(!any_running)
                    .on_press(|app, _| control_task(app, None, ScanControlAction::Stop)),
            ),
        )
        .end(Item::new(refresh_btn, tk.control_h).fold(
            4,
            MenuOption::new("Refresh").on_press(|app, _| {
                refresh_tasks(app);
                wizard::refresh_oast_status(app);
            }),
        ))
        .build(app, cx);

    let list_width = match size {
        Size::Compact => width,
        Size::Regular => 280.0,
        Size::Wide => 340.0,
    };
    let detail_width = match size {
        Size::Compact => width,
        _ => (width - list_width - 1.0).max(240.0),
    };

    let task_list = task_list_panel(app, cx);
    let right_panel = if s.wizard_open {
        wizard::view(app, cx, size)
    } else {
        detail::view(app, cx, size, detail_width)
    };

    let body = if size == Size::Compact {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w_full().grow(1.0).h(0.0).child(task_list))
            .child(ui::divider(t))
            .child(col().w_full().grow(2.0).h(0.0).child(right_panel))
    } else {
        row()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w(list_width).shrink(0.0).h_full().child(task_list))
            .child(ui::vdivider(t))
            .child(col().w(0.0).grow(1.0).h_full().child(right_panel))
    };

    col()
        .key("scans-pane")
        .w_full()
        .h_full()
        .child(toolbar)
        .child(ui::divider(t))
        .child(body)
}

fn task_list_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scans;
    let visible = filter_tasks(&s.tasks, &s.filter_query, s.filter);

    let head = ui::section_header(
        cx,
        "scans-list-head",
        &format!("Tasks ({})", visible.len()),
        [],
    );

    let search_bar = row()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .child(
            ui::field(
                cx,
                "scans-filter-query",
                "Filter scans",
                s.filter_query.clone(),
            )
            .placeholder("Filter by name, kind, state…")
            .on_change(|app: &mut App, _, v| app.scans.filter_query = v)
            .build(cx)
            .w_full(),
        );

    let content = if visible.is_empty() {
        let msg = if s.tasks.is_empty() {
            "Click + New Scan to crawl, audit, discover content, scan an API schema, probe for desync, or mine parameters."
        } else {
            "No scan tasks match the current filter."
        };
        col()
            .key("scans-list-empty")
            .w_full()
            .grow(1.0)
            .pad_xy(tk.inset, tk.block)
            .gap(space::XS)
            .child(role::body_strong(
                t,
                if s.tasks.is_empty() {
                    "No scans yet"
                } else {
                    "No matching scans"
                },
            ))
            .child(role::body(t, msg).color(t.colors.text_muted))
    } else {
        let mut rows = col()
            .key("scans-task-rows")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .scroll_y();
        for task in &visible {
            rows = rows.child(task_row(app, cx, task)).child(ui::divider(t));
        }
        rows
    };

    col()
        .key("scans-task-list")
        .w_full()
        .grow(1.0)
        .h_full()
        .child(head)
        .child(search_bar)
        .child(ui::divider(t))
        .child(content)
}

fn task_row(app: &App, cx: &Cx, task: &ScanTaskSummary) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = task.id;
    let selected = app.scans.selected_id == Some(id) && !app.scans.wizard_open;
    let running = task.state.is_running();

    let counters = format!(
        "#{} · {} pages · {} found · {}/{} · {} req",
        task.id,
        task.pages_crawled,
        task.paths_found,
        task.items_done,
        task.items_total,
        task.requests_sent,
    );

    let mut sev_badges = wrap_row().gap(space::XS).align(Align::Center);
    let total_issues = issue_total(task);
    if total_issues > 0 {
        for sev in SEVERITIES {
            let count = task.issue_counts.get(sev).copied().unwrap_or(0);
            if count > 0 {
                sev_badges = sev_badges.child(ui::tag(
                    cx,
                    format!("{}{count}", severity_short_prefix(sev)),
                    severity_tone(sev),
                ));
            }
        }
    }

    let mut item = col()
        .key(format!("scans-task-{id}"))
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(space::XS)
        .hover_fill(if selected {
            color::selection(t)
        } else {
            color::hover(t)
        })
        .on_press(move |app: &mut App| select_task(app, id))
        .child(
            row()
                .w_full()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    role::body_strong(t, task.name.clone())
                        .tooltip(task.name.clone())
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(ui::tag(cx, task.kind.short_label(), Tone::Neutral))
                .child(ui::tag(cx, task.state.label(), state_tone(task.state))),
        )
        .child(
            row().w_full().gap(space::XS).align(Align::Center).child(
                role::caption(t, counters.clone())
                    .tooltip(counters)
                    .min_w(0.0)
                    .grow(1.0),
            ),
        );

    if total_issues > 0 {
        item = item.child(sev_badges);
    }

    if selected {
        let mut actions = row().w_full().gap(space::XS).align(Align::Center);
        if running && task.state != ScanState::Paused {
            actions = actions.child(
                ui::icon_button(
                    cx,
                    &format!("scans-row-pause-{id}"),
                    "Pause",
                    Builtin::Pause,
                )
                .on_press(move |app: &mut App, _| {
                    control_task(app, Some(id), ScanControlAction::Pause);
                })
                .build(cx),
            );
        } else if task.state == ScanState::Paused {
            actions = actions.child(
                ui::icon_button(
                    cx,
                    &format!("scans-row-resume-{id}"),
                    "Resume",
                    Builtin::Play,
                )
                .on_press(move |app: &mut App, _| {
                    control_task(app, Some(id), ScanControlAction::Resume);
                })
                .build(cx),
            );
        }
        if running {
            actions = actions.child(
                ui::icon_button(
                    cx,
                    &format!("scans-row-stop-{id}"),
                    "Stop",
                    Builtin::CircleX,
                )
                .on_press(move |app: &mut App, _| {
                    control_task(app, Some(id), ScanControlAction::Stop);
                })
                .build(cx),
            );
        } else {
            actions = actions.child(
                ui::icon_button(
                    cx,
                    &format!("scans-row-rerun-{id}"),
                    "Rerun",
                    Builtin::Refresh,
                )
                .on_press(move |app: &mut App, _| rerun_task(app, id))
                .build(cx),
            );
        }
        actions = actions.child(el().grow(1.0)).child(
            ui::icon_button(cx, &format!("scans-row-del-{id}"), "Delete", Builtin::Trash)
                .on_press(move |app: &mut App, _| delete_task(app, id))
                .build(cx),
        );
        item = item.fill(color::selection(t)).child(actions);
    }

    item
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::Arc;

    use penta_core::{BlobStore, EventBus, WorkspaceStore};
    use penta_policy::{EgressPacer, NoiseProfile, ScopePolicy};
    use penta_proxy::browser::{BrowserCrawlReport, CrawledPage, PageForm, ScriptRequest};
    use penta_proxy::crawler::{CrawlReport, DiscoveredForm};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    use super::host::{
        MAX_LOG_LINES, MAX_TASKS, ScanDeps, ScanRegistry, enabled_active_checks,
        run_task_in_registry,
    };
    use super::model::{
        ApiOptions, ScanControlAction, ScanKind, ScanState, ScanTaskSpec, api_spec_requests,
        parse_seeds, requests_from_browser_crawl, requests_from_crawl, scope_to_seed_urls,
        validate_spec,
    };
    use super::wizard::WizardState;

    fn test_deps(policy: ScopePolicy) -> (ScanDeps, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "penta-weft-scans-test-{}-{}",
            std::process::id(),
            super::model::now_ms()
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
            active_oast: Arc::new(Mutex::new(None)),
            active_oast_dns: Arc::new(Mutex::new(None)),
        };
        (deps, dir)
    }

    #[test]
    fn a_stopped_or_failed_task_keeps_the_progress_it_reached() {
        use super::model::{ScanTaskSummary, progress_fraction};

        let task = |state: ScanState| ScanTaskSummary {
            id: 1,
            name: "t".to_string(),
            kind: ScanKind::Crawl,
            state,
            created_at_ms: 0,
            finished_at_ms: None,
            pages_crawled: 0,
            paths_found: 0,
            items_total: 4,
            items_done: 1,
            requests_sent: 0,
            current_url: None,
            issue_counts: Default::default(),
            error: None,
        };
        assert_eq!(progress_fraction(&task(ScanState::Crawling)), 0.25);
        assert_eq!(progress_fraction(&task(ScanState::Stopped)), 0.25);
        assert_eq!(progress_fraction(&task(ScanState::Failed)), 0.25);
        assert_eq!(progress_fraction(&task(ScanState::Finished)), 1.0);
    }

    #[test]
    fn parse_seeds_normalizes_dedupes_and_rejects_non_http() {
        let (seeds, rejected) = parse_seeds(
            "example.test\nhttps://example.test/\nhttp://127.0.0.1:8080/app, ftp://bad.test/file, not a url",
        );
        assert_eq!(
            seeds,
            vec![
                "https://example.test/".to_string(),
                "http://127.0.0.1:8080/app".to_string()
            ]
        );
        assert_eq!(rejected, vec!["ftp://bad.test/file", "not a url"]);
    }

    #[test]
    fn scope_to_seed_urls_handles_wildcards_and_loopback() {
        let urls = scope_to_seed_urls(&["*.app.example".into(), "localhost:3000".into()], false);
        assert_eq!(urls, vec!["https://app.example/", "http://localhost:3000/"]);
        let loopback = scope_to_seed_urls(&[], true);
        assert_eq!(loopback, vec!["http://127.0.0.1/"]);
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
        let (safe, skipped) = api_spec_requests(&api)?;
        assert_eq!(safe.len(), 1);
        assert_eq!(safe[0].method, "GET");
        assert_eq!(skipped.len(), 2);

        api.include_unsafe_methods = true;
        let (all, skipped_after) = api_spec_requests(&api)?;
        assert_eq!(all.len(), 3);
        assert!(skipped_after.is_empty());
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
                    field_names: vec!["user".into(), "pass word".into()],
                },
                DiscoveredForm {
                    action_url: "http://t/search?lang=en".into(),
                    method: "get".into(),
                    field_names: vec!["q".into()],
                },
            ],
            ..CrawlReport::default()
        };
        let fast = requests_from_crawl(&crawl, &["http://t/".into()], false);
        assert_eq!(fast.len(), 4);
        assert_eq!(fast[2].method, "POST");
        assert_eq!(fast[2].body, "user=1&pass%20word=1");
        assert_eq!(
            requests_from_crawl(&crawl, &["http://t/".into()], true).len(),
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
        let b_reqs = requests_from_browser_crawl(&browser, &["http://t/".into()]);
        assert_eq!(b_reqs.len(), 4);
        assert_eq!(b_reqs[3].url, "http://t/api/graphql");
        assert!(!b_reqs[3].headers.contains(":authority"));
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
        disc_spec.discovery.wordlist = vec!["secret".into(), "missing-path".into()];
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
                .any(|p| p.url.ends_with("/secret") && p.status == 200)
        );

        // 3. Enabled active YAML template helper loads cleanly from workspace store
        assert!(enabled_active_checks(&deps.store).is_empty());

        let active_yaml = penta_proxy::templates::sample_active_template_yaml();
        deps.store
            .upsert_audit_template(&penta_core::AuditTemplateRecord {
                id: "tpl-active-test".into(),
                name: "Sample Active Check".into(),
                severity: "medium".into(),
                enabled: true,
                yaml_text: active_yaml.into(),
                updated_at_ms: 1,
            })
            .unwrap();
        assert_eq!(enabled_active_checks(&deps.store).len(), 1);

        // 4. Real Active Audit + Desync tasks run through operator scope & pacer
        let mut audit_spec = ScanTaskSpec::default_for(ScanKind::Audit);
        audit_spec.name = "Loopback Active Audit".into();
        audit_spec.seeds = vec![format!("http://{addr}/about?q=hello")];
        audit_spec.audit.checks = vec![penta_proxy::active::CheckId::XssReflected];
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
}

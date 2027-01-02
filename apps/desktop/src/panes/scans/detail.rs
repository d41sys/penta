//! The selected scan: a summary row with its controls, the progress line, then Issues (with
//! the chosen issue's evidence and proof exchange), Requests and Log.

use std::rc::Rc;

use domain::lookup_living_remediation;
use proxy::active::{AuditIssue, Confidence, InsertionKind};
use proxy::api_scan::EndpointFinding;
use proxy::crawler::{LeftOut, LeftOutWhy};
use proxy::scan_report::UntestedReason;
use weft::kit::{ContextMenu, MenuOption, ProgressBar, Tone};
use weft::{Act, Align, Builtin, ContextEvent, Cx, El, ScrollState, col, list, row};

use super::ai_app;
use super::model::{
    DetailTab, ScanControlAction, ScanKind, ScanState, ScanTaskDetail, ScanTaskSummary,
    SelectedFinding, evidence_snippets, format_param_location, insertion_kind_label, issue_total,
    progress_fraction, severity_name_from_api, state_tone, untested_key,
};
use crate::App;
use crate::panes::editor::pair::{Half, Pair, Which};
use crate::panes::findings;
use crate::panes::message::{self, MenuKind, Message};
use ui::{self, FadeScroll, Kind, Size, Tokens, grid, space, text as role};

fn confidence_key(c: Confidence) -> &'static str {
    match c {
        Confidence::Certain => "scans.confidence.certain",
        Confidence::Firm => "scans.confidence.firm",
        Confidence::Tentative => "scans.confidence.tentative",
    }
}

pub fn select_finding(app: &mut App, sel: SelectedFinding, traffic_id: Option<i64>) {
    app.scans.selected_finding = Some(sel);
    app.scans.proof_wanted = traffic_id;
    app.scans.proof = None;
    app.scans.proof_error = None;
    let (Some(host), Some(tid)) = (app.host.clone(), traffic_id) else {
        return;
    };
    // Finding indices repeat across tasks: the proof lands only on the task it was asked for.
    let task_id = app.scans.selected_id;
    app.spawn(host.history_detail(tid), move |app, _, result| {
        if app.scans.selected_finding != Some(sel)
            || app.scans.selected_id != task_id
            || app.scans.proof_wanted != Some(tid)
        {
            return;
        }
        match result {
            Ok(detail) => {
                app.scans.proof_rev = app.scans.proof_rev.wrapping_add(1);
                app.scans.proof = Some(detail);
            }
            Err(err) => app.scans.proof_error = Some(err),
        }
    });
}

/// The recorded exchange `id`, read when a menu item needs it.
fn recorded(method: &str, url: &str, id: i64) -> Message {
    Message {
        method: method.to_string(),
        host: Message::from_raw(url, String::new(), None, "Scans").host,
        url: url.to_string(),
        record: Some(id),
        source: "Scans".to_string(),
        ..Message::default()
    }
}

/// `el` opens the message menu for `msg` on a right press.
fn with_menu(el: El<App>, msg: Message) -> El<App> {
    el.on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
        app.scans.menu_msg = Some(msg.clone());
        app.scans.menu_url = None;
        app.scans.menu.open_at(ev.at);
    })
}

/// A row's menu: the message menu when a recorded exchange can be read; else only Copy URL
/// when there is a URL; else none.
fn row_menu(el: El<App>, method: &str, url: &str, record: Option<i64>) -> El<App> {
    match record {
        Some(id) => with_menu(el, recorded(method, url, id)),
        None if !url.is_empty() => {
            let url = url.to_string();
            el.on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                app.scans.menu_msg = None;
                app.scans.menu_url = Some(url.clone());
                app.scans.menu.open_at(ev.at);
            })
        }
        None => el,
    }
}

/// One row of the Requests tab: what was found, as a request the tools can load.
struct RequestRow {
    method: String,
    url: String,
    status: String,
    note: String,
    record: Option<i64>,
}

fn request_rows(cx: &Cx, detail: &ScanTaskDetail) -> (Vec<RequestRow>, String) {
    let get = |url: &str, status: String, note: String| RequestRow {
        method: "GET".to_string(),
        url: url.to_string(),
        status,
        note,
        record: None,
    };
    let mut rows = Vec::new();
    let mut summary = String::new();
    match detail.summary.kind {
        ScanKind::Discovery => {
            for p in &detail.discovered {
                let kind = cx.text(if p.is_directory {
                    "scans.disc.directory"
                } else {
                    "scans.disc.file"
                });
                let mut note = cx.format(
                    "scans.disc.bytes",
                    &[("kind", &kind), ("length", &p.length)],
                );
                if let Some(loc) = &p.location {
                    note = cx.format(
                        "scans.disc.redirects",
                        &[("note", &note), ("location", loc)],
                    );
                }
                rows.push(get(&p.url, p.status.to_string(), note));
            }
        }
        ScanKind::ParamDiscovery => {
            for p in &detail.params {
                rows.push(RequestRow {
                    method: p.method.clone(),
                    url: p.url.clone(),
                    status: String::new(),
                    note: cx.format(
                        "scans.disc.parameter",
                        &[
                            ("location", &format_param_location(p.location)),
                            ("name", &p.name),
                            ("reason", &p.reason),
                        ],
                    ),
                    record: None,
                });
            }
        }
        ScanKind::Crawl | ScanKind::CrawlAndAudit => {
            if let Some(c) = &detail.crawl {
                summary = cx.format(
                    "scans.disc.crawled",
                    &[
                        ("pages", &c.pages_crawled),
                        ("skipped", &c.skipped_out_of_scope),
                    ],
                );
                if c.truncated {
                    summary = cx.format("scans.disc.page_limit", &[("summary", &summary)]);
                }
                for u in &c.discovered_urls {
                    rows.push(get(
                        u,
                        String::new(),
                        cx.text("scans.disc.link").to_string(),
                    ));
                }
                for f in &c.forms_discovered {
                    rows.push(RequestRow {
                        method: f.method.to_ascii_uppercase(),
                        url: f.action_url.clone(),
                        status: String::new(),
                        note: cx
                            .format("scans.disc.form", &[("fields", &f.field_names.join(", "))]),
                        record: None,
                    });
                }
            }
        }
        ScanKind::BrowserCrawl | ScanKind::BrowserCrawlAndAudit => {
            if let Some(b) = &detail.browser {
                summary = cx.format(
                    "scans.disc.browsed",
                    &[
                        ("pages", &b.pages.len()),
                        ("hits", &b.dom_hits.len()),
                        ("skipped", &b.skipped_out_of_scope),
                    ],
                );
                if b.truncated {
                    summary = cx.format("scans.disc.page_limit", &[("summary", &summary)]);
                }
                if b.marked_requests_unlisted > 0 {
                    summary = cx.plural(
                        "scans.disc.marked_more",
                        b.marked_requests_unlisted as f64,
                        &[
                            ("summary", &summary),
                            ("count", &b.marked_requests_unlisted),
                        ],
                    );
                }
                for p in &b.pages {
                    let note = cx.format("scans.disc.page", &[("title", &p.title)]);
                    rows.push(get(&p.url, String::new(), note));
                }
                for r in &b.script_requests {
                    rows.push(RequestRow {
                        method: r.method.clone(),
                        url: r.url.clone(),
                        status: String::new(),
                        note: cx.format(
                            "scans.disc.from",
                            &[("kind", &r.kind), ("page", &r.page_url)],
                        ),
                        record: None,
                    });
                }
                for r in &b.marked_requests {
                    rows.push(RequestRow {
                        method: r.method.clone(),
                        url: r.url.clone(),
                        status: String::new(),
                        note: cx
                            .text(if r.body_unread {
                                "scans.disc.marked_unsure"
                            } else {
                                "scans.disc.marked"
                            })
                            .to_string(),
                        record: None,
                    });
                }
                for f in &b.forms {
                    rows.push(RequestRow {
                        method: f.method.to_ascii_uppercase(),
                        url: f.action.clone(),
                        status: String::new(),
                        note: cx.format("scans.disc.form", &[("fields", &f.fields.join(", "))]),
                        record: None,
                    });
                }
                for h in &b.dom_hits {
                    rows.push(get(
                        &h.page_url,
                        String::new(),
                        cx.format(
                            "scans.disc.dom_sink",
                            &[("sink", &h.sink), ("source", &h.source)],
                        ),
                    ));
                }
            }
        }
        ScanKind::AiApp => {
            for r in &detail.spec.requests {
                rows.push(RequestRow {
                    method: r.method.clone(),
                    url: r.url.clone(),
                    status: String::new(),
                    note: cx.text("scans.ai.request").to_string(),
                    record: None,
                });
            }
        }
        ScanKind::Api | ScanKind::Desync => {
            for f in &detail.endpoint_findings {
                rows.push(RequestRow {
                    method: f.method.clone(),
                    url: f.url.clone(),
                    status: String::new(),
                    note: f.title.clone(),
                    record: f.traffic_id,
                });
            }
        }
        ScanKind::Audit | ScanKind::Passive => {
            for url in &detail.spec.seeds {
                rows.push(get(
                    url,
                    String::new(),
                    cx.text("scans.disc.seed").to_string(),
                ));
            }
            for r in &detail.spec.requests {
                rows.push(RequestRow {
                    method: r.method.clone(),
                    url: r.url.clone(),
                    status: String::new(),
                    note: "Request".to_string(),
                    record: None,
                });
            }
            if !detail.spec.traffic_ids.is_empty() {
                let key = if detail.summary.kind == ScanKind::Passive {
                    "scans.disc.reads"
                } else {
                    "scans.disc.also"
                };
                let ids = detail
                    .spec
                    .traffic_ids
                    .iter()
                    .map(|id| format!("#{id}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                summary = cx.format(key, &[("ids", &ids)]);
            }
        }
    }
    (rows, summary)
}

/// Which account a run could not stay signed in as, why, and what that left undone.
fn signed_out_words(cx: &Cx, detail: &ScanTaskDetail) -> Option<String> {
    if let Some(report) = &detail.crawl
        && let Some(out) = &report.signed_out
    {
        let count = report.not_visited_count;
        let why = cx.format(
            "scans.signed_out",
            &[("account", &out.account), ("why", &out.why)],
        );
        let rest = cx.plural(
            "scans.signed_out.visits",
            count as f64,
            &[("count", &count)],
        );
        return Some(format!("{why}. {rest}"));
    }
    let why = detail.audit_signed_out.as_ref()?;
    let count = detail.untested.count(UntestedReason::SignInFailed);
    let account = detail.spec.account.as_deref()?;
    let why = cx.format("scans.signed_out", &[("account", &account), ("why", why)]);
    let rest = cx.plural(
        "scans.signed_out.requests",
        count as f64,
        &[("count", &count)],
    );
    Some(format!("{why}. {rest}"))
}

/// The lower area: the chosen scan as a part, and under it the chosen issue when one is.
pub fn view(app: &App, cx: &Cx, size: Size, span: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let s = &app.scans;
    let summary = s.selected_id.and_then(|id| {
        s.tasks
            .iter()
            .find(|x| x.id == id)
            .cloned()
            .or_else(|| s.detail.as_ref().map(|d| d.summary.clone()))
    });
    let Some(summary) = summary else {
        return ui::part("scans-detail")
            .title(cx.text("scans.title_one"))
            .body([ui::empty_state(
                cx,
                "scans-detail-missing",
                cx.text("scans.removed"),
                Some(cx.text("scans.removed_hint")),
                None,
            )])
            .build(t);
    };
    let detail = s.detail.as_ref().filter(|d| d.summary.id == summary.id);
    let scan = scan_part(app, cx, size, &summary, detail, span.0);
    let (Some(sel), DetailTab::Overview) = (s.selected_finding, s.detail_tab) else {
        return scan;
    };
    let split = ui::split(
        "scans-issues-split",
        cx.text("scans.resize_issue"),
        &s.split_issues,
        span,
    )
    .over(0.5);
    let second = split.layout().second;
    let finding = if let SelectedFinding::AiCheck(at) = sel {
        ai_app::check_area(app, cx, detail, at, size, second)
    } else {
        let issues: &[AuditIssue] = detail.map_or(&[], |d| d.issues.as_slice());
        let endpoints: &[EndpointFinding] = detail.map_or(&[], |d| d.endpoint_findings.as_slice());
        finding_area(app, cx, sel, issues, endpoints, size, second)
    };
    split.build(cx, scan, finding, |app| &mut app.scans.split_issues)
}

/// The scan's controls, at the end of its strip: what applies to its state, then Rename and
/// Delete.
fn controls(cx: &Cx, summary: &ScanTaskSummary) -> Vec<El<App>> {
    let task_id = summary.id;
    let running = summary.state.is_running();
    let control = |key: &'static str, label: &str, icon: Builtin, action: ScanControlAction| {
        ui::icon_button(cx, key, label, icon)
            .on_press(move |app: &mut App, _| super::control_task(app, Some(task_id), action))
            .build(cx)
    };
    let mut out = Vec::new();
    if summary.state == ScanState::Paused {
        out.push(control(
            "scans-task-resume",
            cx.text("scans.resume"),
            Builtin::Play,
            ScanControlAction::Resume,
        ));
    } else if running {
        out.push(control(
            "scans-task-pause",
            cx.text("scans.pause"),
            Builtin::Pause,
            ScanControlAction::Pause,
        ));
    }
    if running {
        out.push(control(
            "scans-task-stop",
            cx.text("ui.stop"),
            Builtin::CircleX,
            ScanControlAction::Stop,
        ));
    } else {
        out.push(
            ui::icon_button(
                cx,
                "scans-task-rerun",
                cx.text("scans.rerun"),
                Builtin::Refresh,
            )
            .on_press(move |app: &mut App, _| super::rerun_task(app, task_id))
            .build(cx),
        );
    }
    let rename_to = summary.name.clone();
    out.push(
        ui::icon_button(
            cx,
            "scans-task-rename",
            cx.text("scans.rename"),
            Builtin::Pencil,
        )
        .on_press(move |app: &mut App, _| {
            app.scans.renaming = Some((task_id, rename_to.clone()));
        })
        .build(cx),
    );
    out.push(
        ui::icon_button(
            cx,
            "scans-task-delete",
            cx.text("scans.delete"),
            Builtin::Trash,
        )
        .on_press(move |app: &mut App, _| super::delete_task(app, task_id))
        .build(cx),
    );
    out
}

/// The chosen scan: its name, state and controls in the strip, then its progress and the
/// Issues, Requests and Log of its results.
fn scan_part(
    app: &App,
    cx: &Cx,
    size: Size,
    summary: &ScanTaskSummary,
    detail: Option<&ScanTaskDetail>,
    width: f32,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scans;
    let task_id = summary.id;

    let strip = ui::part::title_strip(
        t,
        "scans-detail-strip",
        Some(&summary.name),
        None,
        Some((
            format!(
                "{}, {}",
                cx.text(summary.kind.key()),
                cx.text(summary.state.key())
            ),
            state_tone(summary.state),
        )),
        controls(cx, summary),
    );

    // The progress line: the bar, then the counts as separate words.
    let frac = progress_fraction(summary);
    let mut progress = row()
        .key("scans-progress-strip")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.block)
        .align(Align::Center)
        .child(
            ProgressBar::new("scans-task-progress", cx.text("scans.progress"))
                .value(Some(frac))
                .value_text(format!("{}%", (frac * 100.0).round() as usize))
                .tone(state_tone(summary.state))
                .build(cx)
                .w(0.0)
                .grow(1.0)
                .min_w(120.0),
        );
    if size != Size::Compact {
        for c in [
            cx.format("scans.progress.pages", &[("count", &summary.pages_crawled)]),
            cx.plural(
                "scans.progress.paths",
                summary.paths_found as f64,
                &[("count", &summary.paths_found)],
            ),
            cx.format(
                "scans.progress.requests",
                &[("count", &summary.requests_sent)],
            ),
        ] {
            progress = progress.child(role::label(t, c).color(t.colors.text_muted).shrink(0.0));
        }
    }
    let mut top = col().w_full().shrink(0.0).pad_xy(0.0, space::XS);
    top = match &s.renaming {
        Some((rid, draft)) if *rid == task_id => top.child(rename_bar(cx, draft)),
        _ => top.child(progress),
    };
    let edges = weft::Edges {
        top: 0.0,
        right: tk.inset,
        bottom: space::SM,
        left: tk.inset,
    };
    if let Some(url) = summary
        .current_url
        .as_ref()
        .filter(|_| summary.state.is_running())
    {
        top = top.child(
            row()
                .w_full()
                .pad_edges(edges)
                .gap(tk.gap)
                .child(
                    role::label(t, cx.text("scans.now"))
                        .color(t.colors.text_muted)
                        .shrink(0.0),
                )
                .child(
                    role::data_muted(t, url.clone())
                        .tooltip(url.clone())
                        .min_w(0.0),
                ),
        );
    }
    if let Some(account) = detail.and_then(|d| d.spec.account.as_deref()) {
        top = top.child(
            row().key("scans-sent-as").w_full().pad_edges(edges).child(
                role::label(t, cx.format("scans.sent_as", &[("account", &account)]))
                    .color(t.colors.text_muted)
                    .min_w(0.0),
            ),
        );
    }
    if let Some(words) = detail.and_then(|d| signed_out_words(cx, d)) {
        top = top.child(
            col()
                .w_full()
                .pad_edges(edges)
                // An alert with no name of its own is said without its words.
                .child(
                    ui::form::error(t, "scans-signed-out", &words)
                        .label(words.clone())
                        .w_full(),
                ),
        );
    }
    let error = detail
        .and_then(|d| d.ai_none.as_ref())
        .map(|why| ai_app::no_baseline_words(cx, why))
        .or_else(|| summary.error.clone());
    if let Some(err) = error {
        top = top.child(
            col()
                .w_full()
                .pad_edges(edges)
                .child(ui::form::error(t, "scans-task-error", &err).w_full()),
        );
    }

    let issues_n = detail.map_or(issue_total(summary), |d| {
        d.issues.len() + d.endpoint_findings.len()
    });
    let requests = detail.map(|d| request_rows(cx, d));
    let requests_n = requests.as_ref().map_or(0, |(r, _)| r.len());
    let log_n = detail.map_or(0, |d| d.log.len());
    let tab_idx = DetailTab::ALL
        .iter()
        .position(|&x| x == s.detail_tab)
        .unwrap_or(0);
    let tabs = ui::segmented(
        "scans-detail-tabs",
        cx.text("scans.results_view"),
        [
            cx.format("scans.tab.issues", &[("count", &issues_n)]),
            cx.format("scans.tab.requests", &[("count", &requests_n)]),
            cx.format("scans.tab.log", &[("count", &log_n)]),
        ],
    )
    .selected(Some(tab_idx))
    .on_select(|app: &mut App, _, i| {
        app.scans.detail_tabs_open = false;
        if let Some(&tab) = DetailTab::ALL.get(i) {
            app.scans.detail_tab = tab;
        }
    })
    .fold(size, s.detail_tabs_open, |app: &mut App, open| {
        app.scans.detail_tabs_open = open;
    })
    .build(cx);
    let tab_row = row()
        .key("scans-detail-tab-row")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::XS)
        .child(tabs);

    let table_w = width;
    let body = match s.detail_tab {
        DetailTab::Overview => issues_view(cx, detail, table_w),
        DetailTab::Discovered => requests_view(cx, requests, table_w),
        DetailTab::Log => log_view(cx, detail),
    };
    let items = match (&s.menu_msg, &s.menu_url) {
        (Some(m), _) => message::menu(app, cx, m, MenuKind::default()),
        (None, Some(url)) => {
            let url = url.clone();
            vec![
                MenuOption::new(cx.text("scans.copy_url"))
                    .icon(Builtin::Copy)
                    .on_press(move |app: &mut App, act| {
                        act.copy(url.clone());
                        app.toast(Tone::Success, app.text("scans.copied_url"));
                    }),
            ]
        }
        (None, None) => Vec::new(),
    };
    let results = ContextMenu::new(
        "scans-message-menu",
        col().w_full().grow(1.0).h(0.0).child(body),
    )
    .items(items)
    .bind(&s.menu, |app: &mut App| &mut app.scans.menu)
    .build(cx);

    ui::part("scans-detail")
        .bar(strip)
        .body([top, tab_row, results.grow(1.0).h(0.0)])
        .build(t)
}

fn rename_bar(cx: &Cx, draft: &str) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .key("scans-rename-bar")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "scans-rename-input",
                cx.text("scans.wizard.name"),
                draft,
            )
            .on_change(|app: &mut App, _, v| {
                if let Some((_, name)) = app.scans.renaming.as_mut() {
                    *name = v;
                }
            })
            .on_submit(|app: &mut App, _| super::commit_rename(app))
            .build(cx)
            .w(0.0)
            .grow(1.0),
        )
        .child(
            ui::button_row("scans-rename-actions")
                .button(
                    "scans-rename-cancel",
                    cx.text("ui.cancel"),
                    Kind::Ghost,
                    |b| b.on_press(|app: &mut App, _| app.scans.renaming = None),
                )
                .button(
                    "scans-rename-save",
                    cx.text("ui.save"),
                    Kind::Primary,
                    |b| b.on_press(|app: &mut App, _| super::commit_rename(app)),
                )
                .build(cx),
        )
}

/// The Issues tab: the scan's issues and endpoint findings, then the inputs it did not test.
fn issues_view(cx: &Cx, detail: Option<&ScanTaskDetail>, width: f32) -> El<App> {
    let t = cx.theme();
    let Some(detail) = detail else {
        return ui::loading_state(cx, "scans-issues-loading", cx.text("scans.reading"));
    };
    if detail.issues.is_empty()
        && detail.endpoint_findings.is_empty()
        && detail.ai.is_empty()
        && detail.untested.total() == 0
        && skipped_count(detail) == 0
    {
        let (title, words) = if detail.summary.state.is_running() {
            (
                cx.text("scans.no_issues"),
                Some(cx.text("scans.no_issues_hint")),
            )
        } else {
            (cx.text("scans.found_none"), None)
        };
        return ui::empty_state(cx, "scans-issues-empty", title, words, None);
    }

    let row_h = grid::Ink::of(t).row_h;
    let lines: Rc<[Line]> = lines_of(detail).into();
    let count = lines.len();
    // Each table's head stays over its own rows.
    let heads: Vec<usize> = (0..count)
        .filter(|&i| {
            matches!(
                lines[i],
                Line::IssuesHead | Line::AiHead | Line::UntestedHead | Line::SkippedHead(_)
            )
        })
        .collect();
    let fade_from = if heads.is_empty() { 0.0 } else { row_h };
    let keys = Rc::clone(&lines);
    let table = list(
        ISSUES_LIST,
        count,
        move |i| keys[i].key(),
        move |app: &App, cx: &Cx, i| match app.scans.detail.as_ref() {
            Some(detail) => line_view(app, cx, detail, lines[i], width),
            None => col(),
        },
    )
    .estimate(move |_| row_h)
    .sticky_header_rows(heads.len(), move |k| heads[k])
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .on_scroll_with(|_: &mut App, act: &mut Act, st: ScrollState| {
        if !ui::track(ISSUES_LIST, &st) {
            act.view_unchanged();
        }
    });
    col()
        .key("scans-issues-table")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(table)
        .children(ui::fades_over(
            cx,
            ISSUES_LIST,
            ui::Surface::Island,
            fade_from,
        ))
}

const ISSUES_LIST: &str = "scans-issues-list";

/// A line of the Issues tab: the scan's issues, then what it did not test, by reason. A place
/// is an index in the task's detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line {
    /// The checks of an AI app test stand for its issues: each has its rates.
    AiHead,
    Ai(usize),
    IssuesHead,
    Issue(usize),
    Endpoint(usize),
    /// The repeats of one alert that are counted only.
    Folded(usize),
    NoIssues,
    UntestedTitle,
    UntestedHead,
    Reason(UntestedReason),
    Untested(usize),
    /// How many inputs of the reason above the list does not hold.
    Unlisted(UntestedReason, usize),
    SkippedTitle(Skipped, usize),
    SkippedHead(Skipped),
    Skipped(Skipped, usize),
    /// How many addresses of the list above it does not hold.
    SkippedMore(Skipped, usize),
}

/// The addresses a crawl did not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Skipped {
    /// It was never going to ask for them.
    LeftOut,
    /// It meant to and did not.
    NotVisited,
}

/// What a crawl of either kind left out: those listed, and how many there were.
fn left_out(detail: &ScanTaskDetail) -> (&[LeftOut], usize) {
    match (&detail.crawl, &detail.browser) {
        (Some(report), _) => (&report.left_out, report.left_out_count),
        (None, Some(report)) => (&report.left_out, report.left_out_count),
        (None, None) => (&[], 0),
    }
}

fn skipped_count(detail: &ScanTaskDetail) -> usize {
    left_out(detail).1 + detail.crawl.as_ref().map_or(0, |r| r.not_visited_count)
}

impl Line {
    fn key(self) -> String {
        match self {
            Line::AiHead => "scans-ai-head".to_string(),
            Line::Ai(at) => format!("scans-ai-{at}"),
            Line::IssuesHead => "scans-issues-head".to_string(),
            Line::Issue(at) => format!("scans-issue-{at}"),
            Line::Endpoint(at) => format!("scans-ep-finding-{at}"),
            Line::Folded(at) => format!("scans-issue-folded-{at}"),
            Line::NoIssues => "scans-issues-none".to_string(),
            Line::UntestedTitle => "scans-untested-title".to_string(),
            Line::UntestedHead => "scans-untested-head".to_string(),
            Line::Reason(reason) => format!("scans-untested-{reason:?}"),
            Line::Untested(at) => format!("scans-untested-{at}"),
            Line::Unlisted(reason, _) => format!("scans-untested-more-{reason:?}"),
            Line::SkippedTitle(list, _) => format!("scans-skipped-{list:?}-title"),
            Line::SkippedHead(list) => format!("scans-skipped-{list:?}-head"),
            Line::Skipped(list, at) => format!("scans-skipped-{list:?}-{at}"),
            Line::SkippedMore(list, _) => format!("scans-skipped-{list:?}-more"),
        }
    }
}

fn lines_of(detail: &ScanTaskDetail) -> Vec<Line> {
    let (issues, endpoints) = (detail.issues.len(), detail.endpoint_findings.len());
    let mut lines = Vec::new();
    if !detail.ai.is_empty() {
        lines.push(Line::AiHead);
        lines.extend((0..detail.ai.len()).map(Line::Ai));
    } else if issues + endpoints == 0 {
        lines.push(Line::NoIssues);
    } else {
        lines.push(Line::IssuesHead);
        lines.extend((0..issues).map(Line::Issue));
        lines.extend((0..endpoints).map(Line::Endpoint));
    }
    lines.extend((0..detail.folded.len()).map(Line::Folded));
    let (not_visited, not_visited_count) = detail
        .crawl
        .as_ref()
        .map_or((0, 0), |r| (r.not_visited.len(), r.not_visited_count));
    let (left, left_count) = left_out(detail);
    for (list, listed, count) in [
        (Skipped::NotVisited, not_visited, not_visited_count),
        (Skipped::LeftOut, left.len(), left_count),
    ] {
        if count == 0 {
            continue;
        }
        lines.extend([Line::SkippedTitle(list, count), Line::SkippedHead(list)]);
        lines.extend((0..listed).map(|at| Line::Skipped(list, at)));
        if count > listed {
            lines.push(Line::SkippedMore(list, count - listed));
        }
    }
    let untested = &detail.untested;
    if untested.total() == 0 {
        return lines;
    }
    lines.extend([Line::UntestedTitle, Line::UntestedHead]);
    for reason in UntestedReason::ALL {
        let count = untested.count(reason);
        if count == 0 {
            continue;
        }
        lines.push(Line::Reason(reason));
        let before = lines.len();
        lines.extend(
            untested
                .listed()
                .iter()
                .enumerate()
                .filter(|(_, input)| input.reason == reason)
                .map(|(at, _)| Line::Untested(at)),
        );
        let unlisted = count - (lines.len() - before);
        if unlisted > 0 {
            lines.push(Line::Unlisted(reason, unlisted));
        }
    }
    lines
}

fn issue_cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; 4] {
    [
        grid::Col::text(cx.text("scans.col.severity"), 96.0),
        grid::Col::fill(cx.text("scans.col.issue"), 180.0),
        grid::Col::text(cx.text("scans.col.confidence"), 120.0).drops(1),
        grid::Col::fill(cx.text("scans.col.where"), 200.0),
    ]
}

fn untested_cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; 3] {
    [
        grid::Col::fill(cx.text("scans.col.input"), 120.0),
        grid::Col::text(cx.text("ui.kind"), 88.0),
        grid::Col::fill("Request", 160.0),
    ]
}

fn skipped_cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; 2] {
    [
        grid::Col::fill(cx.text("scans.col.address"), 200.0),
        grid::Col::fill(cx.text("scans.col.reason"), 160.0),
    ]
}

fn line_view(app: &App, cx: &Cx, detail: &ScanTaskDetail, line: Line, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let (issue_cols, untested_cols) = (issue_cols(cx), untested_cols(cx));
    let issues = || grid::Table::new(&ink, &issue_cols).fit(width);
    let untested = || grid::Table::new(&ink, &untested_cols).fit(width);
    let skipped_cols = skipped_cols(cx);
    let skipped = || grid::Table::new(&ink, &skipped_cols).fit(width);
    let severity = |sev: &str| {
        let color = match sev.to_ascii_lowercase().as_str() {
            "critical" | "high" => t.colors.danger,
            "medium" => t.colors.warning,
            _ => ink.body,
        };
        grid::words(&ink, cx.text(findings::words::severity_key(sev)), color)
    };
    let selected = |sel| app.scans.selected_finding == Some(sel);
    match line {
        Line::AiHead => ai_app::head(cx, width),
        Line::Ai(at) => ai_app::line(app, cx, detail, at, width),
        Line::IssuesHead => issues().head(),
        Line::Issue(at) => {
            let Some(issue) = detail.issues.get(at) else {
                return col();
            };
            let sel = SelectedFinding::AuditIssue(at);
            let proof = issue.proof();
            let cells = [
                severity(&issue.severity),
                grid::words(&ink, issue.title.clone(), ink.body),
                grid::words(&ink, cx.text(confidence_key(issue.confidence)), ink.body),
                grid::mono(
                    &ink,
                    format!(
                        "{} {} ({})",
                        issue.method, issue.url, issue.insertion_point.name
                    ),
                    ink.muted,
                ),
            ];
            let row = issues()
                .row(selected(sel), cells.into_iter().map(Some))
                .on_press(move |app: &mut App| select_finding(app, sel, proof));
            row_menu(row, &issue.method, &issue.url, proof)
        }
        Line::Endpoint(at) => {
            let Some(finding) = detail.endpoint_findings.get(at) else {
                return col();
            };
            let sel = SelectedFinding::EndpointFinding(at);
            let proof = finding.traffic_id;
            let cells = [
                severity(&severity_name_from_api(finding.severity)),
                grid::words(&ink, finding.title.clone(), ink.body),
                grid::words(
                    &ink,
                    finding.confidence.map_or_else(
                        || finding.category.clone(),
                        |confidence| cx.text(confidence_key(confidence)).to_string(),
                    ),
                    ink.body,
                ),
                grid::mono(
                    &ink,
                    format!("{} {}", finding.method, finding.url),
                    ink.muted,
                ),
            ];
            let row = issues()
                .row(selected(sel), cells.into_iter().map(Some))
                .on_press(move |app: &mut App| select_finding(app, sel, proof));
            row_menu(row, &finding.method, &finding.url, proof)
        }
        Line::Folded(at) => {
            let Some(folded) = detail.folded.get(at) else {
                return col();
            };
            grid::note(
                cx,
                cx.format(
                    "scans.folded",
                    &[
                        ("count", &folded.count),
                        ("title", &folded.title),
                        ("input", &folded.parameter),
                        ("origin", &folded.origin),
                    ],
                ),
            )
        }
        Line::NoIssues => grid::note(cx, cx.text("scans.none_found")),
        Line::UntestedTitle => ui::section_header(
            cx,
            "scans-untested-title-strip",
            &cx.format("scans.not_tested", &[("count", &detail.untested.total())]),
            std::iter::empty::<El<App>>(),
        ),
        Line::UntestedHead => untested().head(),
        Line::Reason(reason) => row()
            .w_full()
            .shrink(0.0)
            .h(tk.row_h)
            .pad_xy(tk.inset, 0.0)
            .gap(tk.gap)
            .align(Align::Center)
            .child(role::label(t, cx.text(untested_key(reason))))
            .child(
                role::label(t, detail.untested.count(reason).to_string())
                    .color(t.colors.text_muted),
            ),
        Line::Untested(at) => {
            let Some(left) = detail.untested.listed().get(at) else {
                return col();
            };
            let (name, kind) = match &left.input {
                Some((kind, name)) => (
                    grid::mono(&ink, name.clone(), ink.body),
                    match kind {
                        InsertionKind::PathSegment => cx.text("ui.path"),
                        other => insertion_kind_label(*other),
                    },
                ),
                None => (
                    grid::words(&ink, cx.text("scans.whole_request"), ink.body),
                    "",
                ),
            };
            let cells = [
                name,
                grid::words(&ink, kind, ink.muted),
                grid::mono(
                    &ink,
                    format!("{} {}", left.method, left.url)
                        .trim_start()
                        .to_string(),
                    ink.muted,
                ),
            ];
            let row = untested().row(false, cells.into_iter().map(Some));
            // A History row that could not be read has no method, and no address to offer.
            let url = if left.method.is_empty() {
                ""
            } else {
                &left.url
            };
            row_menu(row, &left.method, url, None)
        }
        Line::Unlisted(_, more) | Line::SkippedMore(_, more) => {
            grid::note(cx, cx.format("scans.and_more", &[("count", &more)]))
        }
        Line::SkippedTitle(list, count) => {
            let (key, title) = match list {
                Skipped::LeftOut => ("scans-left-out-title", "scans.left_out"),
                Skipped::NotVisited => ("scans-not-visited-title", "scans.not_visited"),
            };
            ui::section_header(
                cx,
                key,
                &cx.format(title, &[("count", &count)]),
                std::iter::empty::<El<App>>(),
            )
        }
        Line::SkippedHead(_) => skipped().head(),
        Line::Skipped(list, at) => {
            let found = match list {
                Skipped::LeftOut => left_out(detail).0.get(at).map(|left| {
                    let why = match left.why {
                        LeftOutWhy::AnotherHost => "scans.left_out.another_host",
                        LeftOutWhy::MaySignOutOrDelete => "scans.left_out.unsafe",
                    };
                    (&left.url, cx.text(why).to_string())
                }),
                Skipped::NotVisited => detail
                    .crawl
                    .as_ref()
                    .and_then(|report| report.not_visited.get(at))
                    .map(|left| (&left.url, left.why.clone())),
            };
            let Some((url, why)) = found else {
                return col();
            };
            let cells = [
                grid::mono(&ink, url.clone(), ink.body),
                grid::words(&ink, why, ink.muted),
            ];
            let row = skipped().row(false, cells.into_iter().map(Some));
            row_menu(row, "GET", url, None)
        }
    }
}

/// A labelled line of the inspector: the name muted on the left, the words after it.
pub(super) fn fact(cx: &Cx, name: &str, value: El<App>) -> El<App> {
    let t = cx.theme();
    row()
        .w_full()
        .gap(space::SM)
        .align(Align::Start)
        .child(
            role::label(t, name)
                .color(t.colors.text_muted)
                .w(88.0)
                .shrink(0.0),
        )
        .child(value.w(0.0).grow(1.0).min_w(0.0))
}

/// The chosen issue: its words as a part, beside its proof exchange on the shared pair when it
/// has one.
fn finding_area(
    app: &App,
    cx: &Cx,
    sel: SelectedFinding,
    issues: &[AuditIssue],
    endpoints: &[EndpointFinding],
    size: Size,
    span: (f32, f32),
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    let mut facts = col()
        .key("scans-finding-meta")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS);
    let (title, proof, method, url) = match sel {
        // Drawn by `ai_app::check_area`.
        SelectedFinding::AiCheck(_) => return col(),
        SelectedFinding::AuditIssue(idx) => {
            let Some(issue) = issues.get(idx) else {
                return ui::part("scans-finding")
                    .title(cx.text("scans.col.issue"))
                    .body([ui::empty_state(
                        cx,
                        "scans-inspector-none",
                        cx.text("scans.issue_gone"),
                        None,
                        None,
                    )])
                    .build(t);
            };
            facts = facts
                .child(role::body_strong(t, issue.title.clone()))
                .child(role::body(t, issue.detail.clone()).color(t.colors.text_muted));
            if !issue.payload.is_empty() {
                facts = facts.child(fact(
                    cx,
                    "Payload",
                    role::data(t, issue.payload.clone()).tooltip(issue.payload.clone()),
                ));
            }
            if let Some(d) = &app.scans.proof {
                for (before, matched, after) in
                    evidence_snippets(&d.detail.response_text, &issue.evidence, 60)
                {
                    let snip = format!("{before}[{matched}]{after}");
                    facts = facts.child(fact(
                        cx,
                        cx.text("scans.evidence"),
                        role::data_muted(t, snip.clone()).tooltip(snip),
                    ));
                }
            } else if !issue.evidence.is_empty() {
                let ev = issue.evidence.join(", ");
                facts = facts.child(fact(
                    cx,
                    cx.text("scans.evidence"),
                    role::data_muted(t, ev.clone()).tooltip(ev),
                ));
            }
            // An operator's own check has no text of ours to give.
            if issue.custom_id.is_none() {
                let rem = lookup_living_remediation(issue.check.slug()).plain();
                facts = facts.child(fact(
                    cx,
                    cx.text("scans.fix"),
                    role::body(t, rem.remediation),
                ));
            }
            if let Some(custom) = &issue.custom_id {
                facts = facts.child(fact(cx, "Template", role::body(t, custom.clone())));
            }
            if let Some(fid) = &issue.finding_id {
                facts = facts.child(fact(
                    cx,
                    cx.text("scans.finding"),
                    role::body(t, fid.clone()),
                ));
            }
            (
                cx.text("scans.col.issue"),
                issue.proof(),
                issue.method.clone(),
                issue.url.clone(),
            )
        }
        SelectedFinding::EndpointFinding(idx) => {
            let Some(f) = endpoints.get(idx) else {
                return ui::part("scans-finding")
                    .title(cx.text("scans.finding"))
                    .body([ui::empty_state(
                        cx,
                        "scans-inspector-ep-none",
                        cx.text("scans.finding_gone"),
                        None,
                        None,
                    )])
                    .build(t);
            };
            facts = facts
                .child(role::body_strong(t, f.title.clone()))
                .child(fact(
                    cx,
                    cx.text("scans.rule"),
                    role::body(
                        t,
                        if f.cwe.is_empty() {
                            format!("{}, {}", f.category, f.rule_id)
                        } else {
                            format!("{}, {}, {}", f.category, f.cwe, f.rule_id)
                        },
                    ),
                ));
            if let Some(confidence) = f.confidence {
                facts = facts.child(fact(
                    cx,
                    cx.text("scans.col.confidence"),
                    role::body(t, cx.text(confidence_key(confidence))),
                ));
            }
            if !f.evidence.is_empty() {
                facts = facts.child(fact(
                    cx,
                    cx.text("scans.evidence"),
                    role::data(t, f.evidence.clone()).tooltip(f.evidence.clone()),
                ));
            }
            if !f.remediation.is_empty() {
                facts = facts.child(fact(
                    cx,
                    cx.text("scans.fix"),
                    role::body(t, f.remediation.clone()),
                ));
            }
            if let Some(fid) = &f.finding_id {
                facts = facts.child(fact(
                    cx,
                    cx.text("scans.finding"),
                    role::body(t, fid.clone()),
                ));
            }
            (
                cx.text("scans.finding"),
                f.traffic_id,
                f.method.clone(),
                f.url.clone(),
            )
        }
    };
    let proof = Proof {
        id: proof,
        method: &method,
        url: &url,
        pick: None,
    };
    finding_body(app, cx, title, facts, proof, size, span)
}

/// The exchange that shows a finding, and its request's address while it is read.
pub(super) struct Proof<'a> {
    pub id: Option<i64>,
    pub method: &'a str,
    pub url: &'a str,
    /// The choice of another exchange, in the strip over the words.
    pub pick: Option<El<App>>,
}

/// A finding's words as a part, beside its exchange when it has one.
pub(super) fn finding_body(
    app: &App,
    cx: &Cx,
    title: &str,
    facts: El<App>,
    proof: Proof<'_>,
    size: Size,
    span: (f32, f32),
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "scans-finding-scroll", ui::Surface::Island)
        .child(facts);
    let Some(id) = proof.id else {
        return ui::part("scans-finding")
            .title(title)
            .body([
                scroll,
                role::label(t, cx.text("scans.no_exchange"))
                    .color(t.colors.text_muted)
                    .max_lines(3)
                    .key("scans-proof-none")
                    .pad_xy(tk.inset, tk.block),
            ])
            .build(t);
    };
    let facts = ui::part("scans-finding")
        .title(title)
        .actions(proof.pick)
        .body([scroll])
        .build(t);
    let split = ui::split(
        "scans-proof-split",
        cx.text("scans.resize_exchange"),
        &app.scans.split_proof,
        span,
    )
    .stack(size == Size::Compact)
    .initial(0.34)
    .min(280.0, 360.0);
    let pair_w = split.layout().second.0;
    split.build(
        cx,
        facts,
        proof_pair(app, cx, id, proof.method, proof.url, pair_w),
        |app| &mut app.scans.split_proof,
    )
}

/// The issue's proof exchange: its request as sent and the response it got.
fn proof_pair(app: &App, cx: &Cx, id: i64, method: &str, url: &str, width: f32) -> El<App> {
    let s = &app.scans;
    let shown = s.proof.as_ref().filter(|d| d.detail.record.id == id);
    let failed = s
        .proof_error
        .as_ref()
        .map(|e| cx.format("scans.exchange_failed", &[("error", e)]));
    let msg = match shown {
        Some(d) => Message::from_detail(&d.detail, "Scans"),
        None => recorded(method, url, id),
    };
    let half = |which: Which| {
        let (words, model, get): (&str, _, fn(&mut App) -> &mut weft::kit::ContextMenuModel) =
            match which {
                Which::Request => (
                    cx.text("scans.reading_request"),
                    &s.proof_request_menu,
                    |app| &mut app.scans.proof_request_menu,
                ),
                Which::Response => (
                    cx.text("scans.reading_response"),
                    &s.proof_response_menu,
                    |app| &mut app.scans.proof_response_menu,
                ),
            };
        let words = failed.as_deref().unwrap_or(words);
        let half = match shown {
            Some(d) => Half::read(&d.view, which, s.proof_rev, words),
            None => Half::empty(words),
        };
        let items = if model.is_open() {
            message::menu(app, cx, &msg, MenuKind::default())
        } else {
            Vec::new()
        };
        half.menu(model, get, items)
    };
    Pair::new("scans-proof", &s.pair, |app| &mut app.scans.pair)
        .width(width)
        .hide(hide_finding)
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(app, cx)
}

/// Hide: the issue and its exchange go.
fn hide_finding(app: &mut App, _: &mut Act) {
    let s = &mut app.scans;
    s.selected_finding = None;
    s.proof = None;
    s.proof_error = None;
}

/// The Requests tab: what the scan found, as requests the tools can load.
fn requests_view(cx: &Cx, requests: Option<(Vec<RequestRow>, String)>, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some((rows, summary)) = requests else {
        return ui::loading_state(cx, "scans-disc-loading", cx.text("scans.reading"));
    };
    if rows.is_empty() {
        return ui::empty_state(
            cx,
            "scans-disc-empty",
            cx.text("scans.no_requests"),
            Some(cx.text("scans.no_requests_hint")),
            None,
        );
    }
    let ink = grid::Ink::of(t);
    let cols = [
        grid::Col::text(cx.text("ui.method"), 88.0),
        grid::Col::fill("URL", 240.0),
        grid::Col::num(cx.text("ui.status"), 80.0),
        grid::Col::fill(cx.text("scans.col.found_as"), 160.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let lines: Vec<El<App>> = rows
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let cells = [
                grid::mono(&ink, r.method.clone(), ink.body),
                grid::mono(&ink, r.url.clone(), ink.body),
                grid::figure(&ink, r.status.clone()),
                grid::words(&ink, r.note.clone(), ink.muted),
            ];
            let line = table
                .row(false, cells.into_iter().map(Some))
                .key(format!("scans-req-{idx}"));
            row_menu(line, &r.method, &r.url, r.record)
        })
        .collect();
    let mut out = col().w_full().grow(1.0).h(0.0);
    if !summary.is_empty() {
        out = out.child(
            row()
                .key("scans-disc-summary")
                .w_full()
                .shrink(0.0)
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .align(Align::Center)
                .child(
                    role::label(t, summary.clone())
                        .color(t.colors.text_muted)
                        .tooltip(summary),
                ),
        );
    }
    out.child(table.list(cx, "scans-disc-table", "scans-disc-list", lines, None))
}

/// The Log tab: what the scan did, as the code view shows text.
fn log_view(cx: &Cx, detail: Option<&ScanTaskDetail>) -> El<App> {
    let Some(lines) = detail.map(|d| &d.log).filter(|l| !l.is_empty()) else {
        return ui::empty_state(
            cx,
            "scans-log-empty",
            cx.text("scans.no_log"),
            Some(cx.text("scans.no_log_hint")),
            None,
        );
    };
    let text = lines
        .iter()
        .map(|l| format!("{}  {:<5}  {}", ui::clock(l.time_ms), l.level, l.message))
        .collect::<Vec<_>>()
        .join("\n");
    let version = ui::text_version(&text);
    ui::part::well(
        cx.theme(),
        "scans-log-well",
        [ui::code_view("scans-live-log", text, version).build(cx)],
    )
}

//! The selected scan: a summary row with its controls, the progress line, then Issues (with
//! the chosen issue's evidence and proof exchange), Requests and Log.

use penta_proxy::active::{AuditIssue, Confidence};
use penta_proxy::api_scan::EndpointFinding;
use weft::kit::{Banner, ContextMenu, MenuOption, ProgressBar, Tone};
use weft::{Align, Builtin, ContextEvent, Cx, El, col, row};

use super::model::{
    DetailTab, ScanControlAction, ScanKind, ScanState, ScanTaskDetail, ScanTaskSummary,
    SelectedFinding, evidence_snippets, format_param_location, format_time_ms, issue_total,
    progress_fraction, severity_name_from_api, state_tone,
};
use super::table::{self, W};
use crate::App;
use crate::panes::message::{self, MenuKind, Message};
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid, space, text as role, text_w};

fn control_w(t: &weft::Theme, label: &str) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label) + 2.0 * space::MD + space::XS
}

fn confidence_label(c: Confidence) -> &'static str {
    match c {
        Confidence::Certain => "Certain",
        Confidence::Firm => "Firm",
        Confidence::Tentative => "Tentative",
    }
}

/// "high" → "High".
fn sentence(word: &str) -> String {
    let mut out = word.to_string();
    if let Some(first) = out.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    out
}

pub fn select_finding(app: &mut App, sel: SelectedFinding, traffic_id: Option<i64>) {
    app.scans.selected_finding = Some(sel);
    app.scans.proof_detail = None;
    app.scans.proof_error = None;
    let (Some(host), Some(tid)) = (app.host.clone(), traffic_id) else {
        return;
    };
    // Finding indices repeat across tasks: the proof lands only on the task it was asked for.
    let task_id = app.scans.selected_id;
    app.spawn(host.traffic_detail(tid), move |app, _, result| {
        if app.scans.selected_finding != Some(sel) || app.scans.selected_id != task_id {
            return;
        }
        match result {
            Ok(detail) => app.scans.proof_detail = Some(detail),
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

fn request_rows(detail: &ScanTaskDetail) -> (Vec<RequestRow>, String) {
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
                let mut note = if p.is_directory { "Directory" } else { "File" }.to_string();
                note.push_str(&format!(", {} bytes", p.length));
                if let Some(loc) = &p.location {
                    note.push_str(&format!(", redirects to {loc}"));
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
                    note: format!(
                        "{} parameter {}: {}",
                        format_param_location(p.location),
                        p.name,
                        p.reason
                    ),
                    record: None,
                });
            }
        }
        ScanKind::Crawl | ScanKind::CrawlAndAudit => {
            if let Some(c) = &detail.crawl {
                summary = format!(
                    "{} pages crawled, {} skipped out of scope{}",
                    c.pages_crawled,
                    c.skipped_out_of_scope,
                    if c.truncated {
                        ", page limit reached"
                    } else {
                        ""
                    }
                );
                for u in &c.discovered_urls {
                    rows.push(get(u, String::new(), "Link".to_string()));
                }
                for f in &c.forms_discovered {
                    rows.push(RequestRow {
                        method: f.method.to_ascii_uppercase(),
                        url: f.action_url.clone(),
                        status: String::new(),
                        note: format!("Form: {}", f.field_names.join(", ")),
                        record: None,
                    });
                }
            }
        }
        ScanKind::BrowserCrawl | ScanKind::BrowserCrawlAndAudit => {
            if let Some(b) = &detail.browser {
                summary = format!(
                    "{} pages, {} DOM sink hits, {} skipped out of scope{}",
                    b.pages.len(),
                    b.dom_hits.len(),
                    b.skipped_out_of_scope,
                    if b.truncated {
                        ", page limit reached"
                    } else {
                        ""
                    }
                );
                for p in &b.pages {
                    rows.push(get(&p.url, String::new(), format!("Page: {}", p.title)));
                }
                for r in &b.script_requests {
                    rows.push(RequestRow {
                        method: r.method.clone(),
                        url: r.url.clone(),
                        status: String::new(),
                        note: format!("{} from {}", r.kind, r.page_url),
                        record: None,
                    });
                }
                for f in &b.forms {
                    rows.push(RequestRow {
                        method: f.method.to_ascii_uppercase(),
                        url: f.action.clone(),
                        status: String::new(),
                        note: format!("Form: {}", f.fields.join(", ")),
                        record: None,
                    });
                }
                for h in &b.dom_hits {
                    rows.push(get(
                        &h.page_url,
                        String::new(),
                        format!("DOM sink {} from {}", h.sink, h.source),
                    ));
                }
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
                rows.push(get(url, String::new(), "Seed URL".to_string()));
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
                summary = format!(
                    "{} History exchanges {}",
                    if detail.summary.kind == ScanKind::Passive {
                        "Reads"
                    } else {
                        "Also audits"
                    },
                    detail
                        .spec
                        .traffic_ids
                        .iter()
                        .map(|id| format!("#{id}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    }
    (rows, summary)
}

pub fn view(app: &App, cx: &Cx, size: Size, span: (f32, f32)) -> El<App> {
    let width = span.0;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scans;
    let summary = s.selected_id.and_then(|id| {
        s.tasks
            .iter()
            .find(|x| x.id == id)
            .cloned()
            .or_else(|| s.detail.as_ref().map(|d| d.summary.clone()))
    });
    let Some(summary) = summary else {
        return ui::empty_state(
            cx,
            "scans-detail-missing",
            "Scan removed",
            Some("This scan is no longer in the list."),
            None,
        );
    };
    let task_id = summary.id;
    let detail = s.detail.as_ref().filter(|d| d.summary.id == task_id);

    let header = match &s.renaming {
        Some((rid, draft)) if *rid == task_id => rename_bar(cx, draft),
        _ => summary_bar(app, cx, &summary, width),
    };

    // The progress line: the bar, then the counts as separate words.
    let frac = progress_fraction(&summary);
    let counts = [
        format!("{} pages", summary.pages_crawled),
        format!("{} found", summary.paths_found),
        format!("{} requests", summary.requests_sent),
    ];
    let mut progress = row()
        .key("scans-progress-strip")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.block)
        .align(Align::Center)
        .child(
            ProgressBar::new("scans-task-progress", "Scan progress")
                .value(Some(frac))
                .value_text(format!("{}%", (frac * 100.0).round() as usize))
                .tone(state_tone(summary.state))
                .build(cx)
                .w(0.0)
                .grow(1.0)
                .min_w(120.0),
        );
    if size != Size::Compact {
        for c in counts {
            progress = progress.child(role::label(t, c).color(t.colors.text_muted).shrink(0.0));
        }
    }
    let mut top = col().w_full().shrink(0.0).child(progress);
    if let Some(url) = summary
        .current_url
        .as_ref()
        .filter(|_| summary.state.is_running())
    {
        top = top.child(
            row()
                .w_full()
                .pad_edges(weft::Edges {
                    top: 0.0,
                    right: tk.inset,
                    bottom: space::SM,
                    left: tk.inset,
                })
                .gap(tk.gap)
                .child(role::label(t, "Now").color(t.colors.text_muted).shrink(0.0))
                .child(
                    role::data_muted(t, url.clone())
                        .tooltip(url.clone())
                        .min_w(0.0),
                ),
        );
    }
    if let Some(err) = &summary.error {
        top = top.child(
            col()
                .w_full()
                .pad_edges(weft::Edges {
                    top: 0.0,
                    right: tk.inset,
                    bottom: space::SM,
                    left: tk.inset,
                })
                .child(Banner::callout("scans-task-error", Tone::Danger, err.clone()).build(cx)),
        );
    }

    let issues_n = detail.map_or(issue_total(&summary), |d| {
        d.issues.len() + d.endpoint_findings.len()
    });
    let requests = detail.map(request_rows);
    let requests_n = requests.as_ref().map_or(0, |(r, _)| r.len());
    let log_n = detail.map_or(0, |d| d.log.len());
    let tab_idx = DetailTab::ALL
        .iter()
        .position(|&x| x == s.detail_tab)
        .unwrap_or(0);
    let tabs = ui::segmented(
        "scans-detail-tabs",
        "Scan results view",
        [
            format!("Issues {issues_n}"),
            format!("Requests {requests_n}"),
            format!("Log {log_n}"),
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

    let body = match s.detail_tab {
        DetailTab::Overview => issues_view(app, cx, detail, size, span),
        DetailTab::Discovered => requests_view(cx, requests),
        DetailTab::Log => log_view(cx, detail),
    };

    let items = match (&s.menu_msg, &s.menu_url) {
        (Some(m), _) => message::menu(app, cx, m, MenuKind::default()),
        (None, Some(url)) => {
            let url = url.clone();
            vec![MenuOption::new("Copy URL").icon(Builtin::Copy).on_press(
                move |app: &mut App, act| {
                    act.copy(url.clone());
                    app.toast(Tone::Success, "Copied the URL.");
                },
            )]
        }
        (None, None) => Vec::new(),
    };
    let results = ContextMenu::new(
        "scans-message-menu",
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(ui::section_header(
                cx,
                "scans-detail-tab-head",
                "Results",
                [tabs],
            ))
            .child(body),
    )
    .items(items)
    .bind(&s.menu, |app: &mut App| &mut app.scans.menu)
    .build(cx);

    col()
        .key("scans-detail")
        .w_full()
        .grow(1.0)
        .h_full()
        .child(header)
        .child(top)
        .child(ui::divider(t))
        .child(results)
}

fn rename_bar(cx: &Cx, draft: &str) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .key("scans-rename-bar")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(cx, "scans-rename-input", "Scan name", draft)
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
            ui::button(cx, "scans-rename-save", "Save", Kind::Primary)
                .on_press(|app: &mut App, _| super::commit_rename(app))
                .build(cx),
        )
        .child(
            ui::button(cx, "scans-rename-cancel", "Cancel", Kind::Ghost)
                .on_press(|app: &mut App, _| app.scans.renaming = None)
                .build(cx),
        )
}

/// The selected scan's one row: its name and state, then its controls.
fn summary_bar(app: &App, cx: &Cx, summary: &ScanTaskSummary, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let task_id = summary.id;
    let running = summary.state.is_running();
    let name = summary.name.clone();
    let name_w = text_w(tk.text.body.size, &name).clamp(72.0, 240.0);
    let state = format!("{}, {}", summary.kind.label(), summary.state.label());
    let state_w = text_w(tk.text.label.size, &state);
    let mut tb = ui::toolbar("scans-detail-toolbar", width)
        .start(Item::new(
            role::body_strong(t, name.clone())
                .tooltip(name.clone())
                .min_w(0.0)
                .max_w(240.0),
            name_w,
        ))
        .start(
            Item::new(
                role::label(t, state.clone()).color(t.colors.text_muted),
                state_w,
            )
            .fold(5, MenuOption::new(state).disabled(true)),
        );

    let control = |key: &str, label: &'static str, action: ScanControlAction, kind: Kind| {
        Item::new(
            ui::button(cx, key, label, kind)
                .on_press(move |app: &mut App, _| {
                    super::control_task(app, Some(task_id), action);
                })
                .build(cx),
            control_w(t, label),
        )
        .fold(
            3,
            MenuOption::new(label).on_press(move |app, _| {
                super::control_task(app, Some(task_id), action);
            }),
        )
    };
    if summary.state == ScanState::Paused {
        tb = tb.end(control(
            "scans-task-resume",
            "Resume",
            ScanControlAction::Resume,
            Kind::Quiet,
        ));
    } else if running {
        tb = tb.end(control(
            "scans-task-pause",
            "Pause",
            ScanControlAction::Pause,
            Kind::Quiet,
        ));
    }
    if running {
        tb = tb.end(control(
            "scans-task-stop",
            "Stop",
            ScanControlAction::Stop,
            Kind::Danger,
        ));
    } else {
        tb = tb.end(
            Item::new(
                ui::button(cx, "scans-task-rerun", "Rerun", Kind::Quiet)
                    .on_press(move |app: &mut App, _| super::rerun_task(app, task_id))
                    .build(cx),
                control_w(t, "Rerun"),
            )
            .fold(
                3,
                MenuOption::new("Rerun").on_press(move |app, _| super::rerun_task(app, task_id)),
            ),
        );
    }
    let rename_to = name.clone();
    tb.end(Item::new(
        ui::icon_button(cx, "scans-task-rename", "Rename", Builtin::Pencil)
            .on_press(move |app: &mut App, _| {
                app.scans.renaming = Some((task_id, rename_to.clone()));
            })
            .build(cx)
            .tooltip("Rename"),
        tk.control_h,
    ))
    .end(Item::new(
        ui::icon_button(cx, "scans-task-delete", "Delete scan", Builtin::Trash)
            .on_press(move |app: &mut App, _| super::delete_task(app, task_id))
            .build(cx)
            .tooltip("Delete scan"),
        tk.control_h,
    ))
    .build(app, cx)
}

fn issues_view(
    app: &App,
    cx: &Cx,
    detail: Option<&ScanTaskDetail>,
    size: Size,
    span: (f32, f32),
) -> El<App> {
    let t = cx.theme();
    let s = &app.scans;
    let issues: &[AuditIssue] = detail.map_or(&[], |d| d.issues.as_slice());
    let endpoints: &[EndpointFinding] = detail.map_or(&[], |d| d.endpoint_findings.as_slice());
    if detail.is_none() {
        return ui::empty_state(cx, "scans-issues-loading", "Loading the scan…", None, None);
    }
    if issues.is_empty() && endpoints.is_empty() {
        return ui::empty_state(
            cx,
            "scans-issues-empty",
            "No issues yet",
            Some("Confirmed issues appear here as the scan finds them."),
            None,
        );
    }

    let ink = grid::Ink::of(t);
    let wide = size != Size::Compact;
    let mut cols = vec![
        ("Severity", table::fit(&ink, "Critical"), false),
        ("Issue", W::Grow(1.6), false),
    ];
    if wide {
        cols.push(("Confidence", table::fit(&ink, "Confidence"), false));
    }
    cols.push(("Where", W::Grow(2.0), false));

    let sev_color = |sev: &str| match sev.to_ascii_lowercase().as_str() {
        "critical" | "high" => t.colors.danger,
        "medium" => t.colors.warning,
        _ => ink.body,
    };

    let mut rows =
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "scans-issues-list", ui::Surface::Island);
    for (idx, issue) in issues.iter().enumerate() {
        let sel = SelectedFinding::AuditIssue(idx);
        let proof = issue.traffic_ids.first().copied();
        let mut cells = vec![
            table::words(&ink, sentence(&issue.severity), sev_color(&issue.severity)),
            table::words(&ink, issue.title.clone(), ink.body),
        ];
        if wide {
            cells.push(table::words(
                &ink,
                confidence_label(issue.confidence),
                ink.body,
            ));
        }
        cells.push(table::data(
            &ink,
            format!(
                "{} {} ({})",
                issue.method, issue.url, issue.insertion_point.name
            ),
            ink.muted,
        ));
        let row = table::row_of(
            &ink,
            format!("scans-issue-{idx}"),
            s.selected_finding == Some(sel),
            &cols,
            cells,
        )
        .on_press(move |app: &mut App| select_finding(app, sel, proof));
        rows = rows.child(row_menu(row, &issue.method, &issue.url, proof));
    }
    for (idx, finding) in endpoints.iter().enumerate() {
        let sel = SelectedFinding::EndpointFinding(idx);
        let sev = severity_name_from_api(finding.severity);
        let proof = finding.traffic_id;
        let mut cells = vec![
            table::words(&ink, sentence(&sev), sev_color(&sev)),
            table::words(&ink, finding.title.clone(), ink.body),
        ];
        if wide {
            cells.push(table::words(&ink, finding.category.clone(), ink.body));
        }
        cells.push(table::data(
            &ink,
            format!("{} {}", finding.method, finding.url),
            ink.muted,
        ));
        let row = table::row_of(
            &ink,
            format!("scans-ep-finding-{idx}"),
            s.selected_finding == Some(sel),
            &cols,
            cells,
        )
        .on_press(move |app: &mut App| select_finding(app, sel, proof));
        rows = rows.child(row_menu(row, &finding.method, &finding.url, proof));
    }

    let list = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(table::head(cx, &ink, "scans-issues-head", &cols))
        .child(rows);
    let Some(sel) = s.selected_finding else {
        return list;
    };
    let split = ui::split(
        "scans-issues-split",
        "Resize the issues and the selected issue",
        &s.split_issues,
        span,
    )
    .axis(ui::Axis::Vertical);
    let inspector = finding_inspector(app, cx, sel, issues, endpoints, size, split.layout().second);
    split.build(cx, list, col().child(inspector), |app| {
        &mut app.scans.split_issues
    })
}

/// A labelled line of the inspector: the name muted on the left, the words after it.
fn fact(cx: &Cx, name: &str, value: El<App>) -> El<App> {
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

fn finding_inspector(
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
    let s = &app.scans;

    let mut facts = col()
        .key("scans-finding-meta")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS);
    let (proof, method, url) = match sel {
        SelectedFinding::AuditIssue(idx) => {
            let Some(issue) = issues.get(idx) else {
                return ui::empty_state(cx, "scans-inspector-none", "Issue gone", None, None);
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
            if let Some(d) = &s.proof_detail {
                for (before, matched, after) in
                    evidence_snippets(&d.response_text, &issue.evidence, 60)
                {
                    let snip = format!("{before}[{matched}]{after}");
                    facts = facts.child(fact(
                        cx,
                        "Evidence",
                        role::data_muted(t, snip.clone()).tooltip(snip),
                    ));
                }
            } else if !issue.evidence.is_empty() {
                let ev = issue.evidence.join(", ");
                facts = facts.child(fact(
                    cx,
                    "Evidence",
                    role::data_muted(t, ev.clone()).tooltip(ev),
                ));
            }
            if let Some(custom) = &issue.custom_id {
                facts = facts.child(fact(cx, "Template", role::body(t, custom.clone())));
            }
            if let Some(fid) = &issue.finding_id {
                facts = facts.child(fact(cx, "Finding", role::body(t, fid.clone())));
            }
            (
                issue.traffic_ids.first().copied(),
                issue.method.clone(),
                issue.url.clone(),
            )
        }
        SelectedFinding::EndpointFinding(idx) => {
            let Some(f) = endpoints.get(idx) else {
                return ui::empty_state(cx, "scans-inspector-ep-none", "Finding gone", None, None);
            };
            facts = facts
                .child(role::body_strong(t, f.title.clone()))
                .child(fact(
                    cx,
                    "Rule",
                    role::body(
                        t,
                        if f.cwe.is_empty() {
                            format!("{}, {}", f.category, f.rule_id)
                        } else {
                            format!("{}, {}, {}", f.category, f.cwe, f.rule_id)
                        },
                    ),
                ));
            if !f.evidence.is_empty() {
                facts = facts.child(fact(
                    cx,
                    "Evidence",
                    role::data(t, f.evidence.clone()).tooltip(f.evidence.clone()),
                ));
            }
            if !f.remediation.is_empty() {
                facts = facts.child(fact(cx, "Fix", role::body(t, f.remediation.clone())));
            }
            if let Some(fid) = &f.finding_id {
                facts = facts.child(fact(cx, "Finding", role::body(t, fid.clone())));
            }
            (f.traffic_id, f.method.clone(), f.url.clone())
        }
    };

    let exchange = if let Some(err) = &s.proof_error {
        col().w_full().grow(1.0).pad(tk.inset).child(
            Banner::callout("scans-proof-err", Tone::Danger, err.clone())
                .title("The proof exchange could not be read")
                .build(cx),
        )
    } else if let Some(id) = proof {
        let msg = match &s.proof_detail {
            Some(d) => Message::from_detail(d, "Scans"),
            None => recorded(&method, &url, id),
        };
        let (req, resp) = match &s.proof_detail {
            Some(d) => (d.request_text.clone(), d.response_text.clone()),
            None => ("Loading…".to_string(), "Loading…".to_string()),
        };
        let half = |key: &str, title: &str, text: String| {
            let version = ui::text_version(&text);
            with_menu(
                col()
                    .w_full()
                    .h_full()
                    .child(ui::section_header(cx, &format!("{key}-head"), title, []))
                    .child(ui::code_view(format!("{key}-{id}"), text, version).build(cx)),
                msg.clone(),
            )
        };
        ui::split(
            "scans-proof-split",
            "Resize the request and the response",
            &s.split_proof,
            span,
        )
        .stack(size == Size::Compact)
        .build(
            cx,
            half("scans-proof-req", "Request", req),
            half("scans-proof-resp", "Response", resp),
            |app| &mut app.scans.split_proof,
        )
    } else {
        ui::empty_state(
            cx,
            "scans-proof-none",
            "No proof exchange",
            Some("This finding was not recorded with a request."),
            None,
        )
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(facts)
        .child(ui::divider(t))
        .child(col().w_full().grow(1.0).h(0.0).child(exchange))
}

fn requests_view(cx: &Cx, requests: Option<(Vec<RequestRow>, String)>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some((rows, summary)) = requests else {
        return ui::empty_state(cx, "scans-disc-loading", "Loading the scan…", None, None);
    };
    if rows.is_empty() {
        return ui::empty_state(
            cx,
            "scans-disc-empty",
            "No requests yet",
            Some("Pages, forms, paths and parameters the scan finds appear here as requests."),
            None,
        );
    }
    let ink = grid::Ink::of(t);
    let cols = [
        ("Method", table::fit(&ink, "OPTIONS"), false),
        ("URL", W::Grow(2.4), false),
        ("Status", table::fit(&ink, "Status"), true),
        ("Found as", W::Grow(1.4), false),
    ];
    let mut list =
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "scans-disc-list", ui::Surface::Island);
    for (idx, r) in rows.iter().enumerate() {
        let row = table::row_of(
            &ink,
            format!("scans-req-{idx}"),
            false,
            &cols,
            vec![
                table::data(&ink, r.method.clone(), ink.body),
                table::data(&ink, r.url.clone(), ink.body),
                table::figure(&ink, r.status.clone()),
                table::words(&ink, r.note.clone(), ink.muted),
            ],
        );
        list = list.child(row_menu(row, &r.method, &r.url, r.record));
    }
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
    out.child(table::head(cx, &ink, "scans-disc-head", &cols))
        .child(list)
}

fn log_view(cx: &Cx, detail: Option<&ScanTaskDetail>) -> El<App> {
    let Some(lines) = detail.map(|d| &d.log).filter(|l| !l.is_empty()) else {
        return ui::empty_state(
            cx,
            "scans-log-empty",
            "No log entries yet",
            Some("What the scan does, its milestones and its errors appear here as it runs."),
            None,
        );
    };
    let text = lines
        .iter()
        .map(|l| {
            format!(
                "{}  {:<5}  {}",
                format_time_ms(l.time_ms),
                l.level,
                l.message
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let version = ui::text_version(&text);
    ui::code_view("scans-live-log", text, version).build(cx)
}

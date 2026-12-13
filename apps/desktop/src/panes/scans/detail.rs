//! Task Detail panel: task lifecycle controls, live progress strip, and 3 segmented tabs
//! (`Overview & Issues`, `Discovered`, `Live Log`) with async proof-exchange inspection.

use penta_proxy::active::{AuditIssue, Confidence};
use penta_proxy::api_scan::EndpointFinding;
use penta_proxy::browser::BrowserCrawlReport;
use penta_proxy::crawler::CrawlReport;
use penta_proxy::discovery::DiscoveredPath;
use penta_proxy::param_miner::DiscoveredParam;
use weft::kit::{Banner, CodeEditor, MenuOption, ProgressBar, Tone};
use weft::{Align, Cx, El, col, row, wrap_row};

use super::model::{
    DetailTab, SEVERITIES, ScanControlAction, ScanKind, ScanLogLine, ScanState, ScanTaskDetail,
    ScanTaskSummary, SelectedFinding, evidence_snippets, format_param_location, format_time_ms,
    issue_total, progress_fraction, severity_name_from_api, severity_tone, state_tone,
};
use crate::App;
use crate::theme;
use crate::ui::{self, Item, Kind, Size, Tokens, color, space, text as role, text_w};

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

fn log_level_tone(level: &str) -> Tone {
    match level {
        "error" => Tone::Danger,
        "issue" | "warn" => Tone::Warning,
        _ => Tone::Neutral,
    }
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

fn discovered_count(summary: &ScanTaskSummary, detail: Option<&ScanTaskDetail>) -> usize {
    match summary.kind {
        ScanKind::Discovery | ScanKind::ParamDiscovery => summary.paths_found,
        ScanKind::Crawl | ScanKind::CrawlAndAudit => detail
            .and_then(|d| d.crawl.as_ref())
            .map_or(summary.pages_crawled, |c| {
                c.discovered_urls.len() + c.forms_discovered.len()
            }),
        ScanKind::BrowserCrawl | ScanKind::BrowserCrawlAndAudit => detail
            .and_then(|d| d.browser.as_ref())
            .map_or(summary.pages_crawled, |b| {
                b.pages.len() + b.script_requests.len() + b.forms.len() + b.dom_hits.len()
            }),
        ScanKind::Api | ScanKind::Desync => detail.map_or(0, |d| d.endpoint_findings.len()),
        ScanKind::Audit => detail.map_or(0, |d| {
            d.spec.seeds.len() + d.spec.traffic_ids.len() + d.spec.requests.len()
        }),
    }
}

pub fn view(app: &App, cx: &Cx, size: Size, detail_width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scans;

    let Some(task_id) = s.selected_id else {
        return ui::empty_state(
            cx,
            "scans-detail-empty",
            "Select a scan",
            Some(
                "Pick a scan task to inspect its issues, discovered items, and live log, or start a new scan.",
            ),
            Some(
                ui::button(cx, "scans-empty-new", "+ New Scan", Kind::Primary)
                    .on_press(|app: &mut App, _| super::open_wizard(app))
                    .build(cx),
            ),
        );
    };

    let summary = s
        .tasks
        .iter()
        .find(|x| x.id == task_id)
        .cloned()
        .or_else(|| s.detail.as_ref().map(|d| d.summary.clone()));
    let Some(summary) = summary else {
        return ui::empty_state(
            cx,
            "scans-detail-missing",
            "Scan removed",
            Some("This scan task is no longer in the session list."),
            None,
        );
    };

    let detail = s.detail.as_ref().filter(|d| d.summary.id == task_id);
    let running = summary.state.is_running();

    // 1. Header bar (inline rename OR name + badges + action toolbar)
    let header_bar = if let Some((rid, ref draft_name)) = s.renaming
        && rid == task_id
    {
        row()
            .key("scans-rename-bar")
            .w_full()
            .shrink(0.0)
            .h(tk.control_h + 2.0 * space::SM)
            .pad_xy(tk.inset, 0.0)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(
                    cx,
                    "scans-rename-input",
                    "Rename scan task",
                    draft_name.clone(),
                )
                .on_change(|app: &mut App, _, v| {
                    if let Some((_, name)) = app.scans.renaming.as_mut() {
                        *name = v;
                    }
                })
                .build(cx)
                .w(0.0)
                .grow(1.0),
            )
            .child(
                ui::button(cx, "scans-rename-save", "Save", Kind::Primary)
                    .on_press(move |app: &mut App, _| super::commit_rename(app))
                    .build(cx),
            )
            .child(
                ui::button(cx, "scans-rename-cancel", "Cancel", Kind::Ghost)
                    .on_press(|app: &mut App, _| app.scans.renaming = None)
                    .build(cx),
            )
    } else {
        let mut tb = ui::toolbar("scans-detail-toolbar", detail_width);
        let name_label = summary.name.clone();
        let name_w = text_w(tk.text.body.size, &name_label).clamp(72.0, 220.0);
        tb = tb.start(Item::new(
            role::body_strong(t, name_label.clone())
                .tooltip(name_label)
                .min_w(0.0)
                .max_w(220.0),
            name_w,
        ));
        let kind_label = summary.kind.short_label();
        tb = tb.start(Item::new(
            ui::tag(cx, kind_label, Tone::Neutral),
            text_w(tk.text.caption.size, kind_label) + space::LG,
        ));
        let state_label = summary.state.label();
        tb = tb.start(Item::new(
            ui::tag(cx, state_label, state_tone(summary.state)),
            text_w(tk.text.caption.size, state_label) + space::LG,
        ));

        if running && summary.state != ScanState::Paused {
            tb = tb.end(
                Item::new(
                    ui::button(cx, "scans-task-pause", "Pause", Kind::Quiet)
                        .on_press(move |app: &mut App, _| {
                            super::control_task(app, Some(task_id), ScanControlAction::Pause);
                        })
                        .build(cx),
                    control_w(t, "Pause"),
                )
                .fold(
                    3,
                    MenuOption::new("Pause").on_press(move |app, _| {
                        super::control_task(app, Some(task_id), ScanControlAction::Pause);
                    }),
                ),
            );
        }
        if summary.state == ScanState::Paused {
            tb = tb.end(
                Item::new(
                    ui::button(cx, "scans-task-resume", "Resume", Kind::Quiet)
                        .on_press(move |app: &mut App, _| {
                            super::control_task(app, Some(task_id), ScanControlAction::Resume);
                        })
                        .build(cx),
                    control_w(t, "Resume"),
                )
                .fold(
                    3,
                    MenuOption::new("Resume").on_press(move |app, _| {
                        super::control_task(app, Some(task_id), ScanControlAction::Resume);
                    }),
                ),
            );
        }
        if running {
            tb = tb.end(
                Item::new(
                    ui::button(cx, "scans-task-stop", "Stop", Kind::Danger)
                        .on_press(move |app: &mut App, _| {
                            super::control_task(app, Some(task_id), ScanControlAction::Stop);
                        })
                        .build(cx),
                    control_w(t, "Stop"),
                )
                .fold(
                    4,
                    MenuOption::new("Stop").on_press(move |app, _| {
                        super::control_task(app, Some(task_id), ScanControlAction::Stop);
                    }),
                ),
            );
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
                    MenuOption::new("Rerun")
                        .on_press(move |app, _| super::rerun_task(app, task_id)),
                ),
            );
        }
        let current_name = summary.name.clone();
        let current_name_menu = summary.name.clone();
        tb = tb.end(
            Item::new(
                ui::button(cx, "scans-task-rename", "Rename", Kind::Ghost)
                    .on_press(move |app: &mut App, _| {
                        app.scans.renaming = Some((task_id, current_name.clone()));
                    })
                    .build(cx),
                control_w(t, "Rename"),
            )
            .fold(
                1,
                MenuOption::new("Rename").on_press(move |app: &mut App, _| {
                    app.scans.renaming = Some((task_id, current_name_menu.clone()));
                }),
            ),
        );
        tb = tb.end(
            Item::new(
                ui::button(cx, "scans-task-delete", "Delete", Kind::Danger)
                    .on_press(move |app: &mut App, _| super::delete_task(app, task_id))
                    .build(cx),
                control_w(t, "Delete"),
            )
            .fold(
                2,
                MenuOption::new("Delete").on_press(move |app, _| super::delete_task(app, task_id)),
            ),
        );
        tb.build(app, cx)
    };

    // 2. Progress & counters strip
    let frac = progress_fraction(&summary);
    let pct_label = format!("{}%", (frac * 100.0).round() as usize);
    let counters_text = format!(
        "#{} · {} pages · {} found · {}/{} items · {} req · {} issues",
        summary.id,
        summary.pages_crawled,
        summary.paths_found,
        summary.items_done,
        summary.items_total,
        summary.requests_sent,
        issue_total(&summary),
    );

    let mut progress_block = col()
        .key("scans-progress-strip")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(space::XS)
        .child(
            row().w_full().gap(tk.gap).align(Align::Center).child(
                ProgressBar::new("scans-task-progress", "Scan progress")
                    .value(Some(frac))
                    .value_text(pct_label)
                    .tone(state_tone(summary.state))
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
            ),
        )
        .child(
            role::caption(t, counters_text.clone())
                .tooltip(counters_text)
                .min_w(0.0),
        );

    if let Some(url) = &summary.current_url {
        let now_str = format!("Now: {url}");
        progress_block = progress_block.child(
            role::data_muted(t, now_str.clone())
                .tooltip(now_str)
                .min_w(0.0),
        );
    }
    if let Some(err) = &summary.error {
        progress_block = progress_block
            .child(Banner::callout("scans-task-error", Tone::Danger, err.clone()).build(cx));
    }

    // 3. Detail tabs header (`Overview & Issues`, `Discovered`, `Live Log`)
    let total_issues = detail.map_or(issue_total(&summary), |d| {
        d.issues.len() + d.endpoint_findings.len()
    });
    let disc_count = discovered_count(&summary, detail);
    let log_count = detail.map_or(0, |d| d.log.len());

    let tab_labels = [
        format!("Overview & Issues ({total_issues})"),
        format!("Discovered ({disc_count})"),
        format!("Live Log ({log_count})"),
    ];
    let tab_idx = DetailTab::ALL
        .iter()
        .position(|&x| x == s.detail_tab)
        .unwrap_or(0);
    let tab_size = if detail_width < 520.0 {
        Size::Compact
    } else {
        size
    };
    let tabs_seg = ui::segmented("scans-detail-tabs", "Scan detail view", tab_labels)
        .selected(Some(tab_idx))
        .on_select(|app: &mut App, _, i| {
            app.scans.detail_tabs_open = false;
            if let Some(&tab) = DetailTab::ALL.get(i) {
                app.scans.detail_tab = tab;
            }
        })
        .fold(tab_size, s.detail_tabs_open, |app: &mut App, open| {
            app.scans.detail_tabs_open = open;
        })
        .build(cx);

    let tabs_header = ui::section_header(cx, "scans-detail-tab-head", "Details", [tabs_seg]);

    // 4. Tab content
    let body = match s.detail_tab {
        DetailTab::Overview => overview_and_issues_view(app, cx, &summary, detail, size),
        DetailTab::Discovered => discovered_view(cx, &summary, detail),
        DetailTab::Log => live_log_view(cx, detail),
    };

    col()
        .key("scans-detail")
        .w_full()
        .grow(1.0)
        .h_full()
        .child(header_bar)
        .child(ui::divider(t))
        .child(progress_block)
        .child(ui::divider(t))
        .child(tabs_header)
        .child(body)
}

fn overview_and_issues_view(
    app: &App,
    cx: &Cx,
    summary: &ScanTaskSummary,
    detail: Option<&ScanTaskDetail>,
    size: Size,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    // Severity summary strip
    let mut sev_row = wrap_row()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(role::label(t, "Severity summary:"));

    let mut any_sev = false;
    for sev in SEVERITIES {
        let count = summary.issue_counts.get(sev).copied().unwrap_or(0);
        if count > 0 {
            any_sev = true;
            let mut label = sev.to_string();
            if let Some(first) = label.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
            sev_row = sev_row.child(ui::tag(cx, format!("{label}: {count}"), severity_tone(sev)));
        }
    }
    if !any_sev {
        sev_row = sev_row.child(role::caption(t, "No issues recorded yet"));
    }

    let issues: &[AuditIssue] = detail.map_or(&[], |d| d.issues.as_slice());
    let endpoints: &[EndpointFinding] = detail.map_or(&[], |d| d.endpoint_findings.as_slice());

    if issues.is_empty() && endpoints.is_empty() {
        return col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(sev_row)
            .child(ui::divider(t))
            .child(ui::empty_state(
                cx,
                "scans-issues-empty",
                "No issues confirmed yet",
                Some(
                    "Confirmed vulnerabilities, API findings, smuggling probes, and DOM sink hits appear here as the scan runs.",
                ),
                None,
            ));
    }

    let mut list_col = col()
        .key("scans-issues-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    for (idx, issue) in issues.iter().enumerate() {
        let sel = SelectedFinding::AuditIssue(idx);
        let selected = app.scans.selected_finding == Some(sel);
        let proof_tid = issue.traffic_ids.first().copied();
        let meta = format!(
            "{} · {}:{} · {} {}",
            confidence_label(issue.confidence),
            format!("{:?}", issue.insertion_point.kind).to_ascii_lowercase(),
            issue.insertion_point.name,
            issue.method,
            issue.url
        );
        let mut item = col()
            .key(format!("scans-issue-{idx}"))
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(space::XS)
            .hover_fill(if selected {
                color::selection(t)
            } else {
                color::hover(t)
            })
            .on_press(move |app: &mut App| select_finding(app, sel, proof_tid))
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        issue.severity.clone(),
                        severity_tone(&issue.severity),
                    ))
                    .child(
                        role::body_strong(t, issue.title.clone())
                            .tooltip(issue.title.clone())
                            .min_w(0.0)
                            .grow(1.0),
                    )
                    .child(ui::tag(
                        cx,
                        confidence_label(issue.confidence),
                        Tone::Neutral,
                    )),
            )
            .child(role::data_muted(t, meta.clone()).tooltip(meta).min_w(0.0));
        if selected {
            item = item.fill(color::selection(t));
        }
        list_col = list_col.child(item).child(ui::divider(t));
    }

    for (idx, finding) in endpoints.iter().enumerate() {
        let sel = SelectedFinding::EndpointFinding(idx);
        let selected = app.scans.selected_finding == Some(sel);
        let sev_str = severity_name_from_api(finding.severity);
        let proof_tid = finding.traffic_id;
        let meta = format!(
            "{} · {} · {} {}",
            finding.category, finding.rule_id, finding.method, finding.url
        );
        let mut item = col()
            .key(format!("scans-ep-finding-{idx}"))
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(space::XS)
            .hover_fill(if selected {
                color::selection(t)
            } else {
                color::hover(t)
            })
            .on_press(move |app: &mut App| select_finding(app, sel, proof_tid))
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::tag(cx, sev_str.clone(), severity_tone(&sev_str)))
                    .child(
                        role::body_strong(t, finding.title.clone())
                            .tooltip(finding.title.clone())
                            .min_w(0.0)
                            .grow(1.0),
                    )
                    .child(ui::tag(cx, finding.category.clone(), Tone::Neutral)),
            )
            .child(role::data_muted(t, meta.clone()).tooltip(meta).min_w(0.0));
        if selected {
            item = item.fill(color::selection(t));
        }
        list_col = list_col.child(item).child(ui::divider(t));
    }

    let inspector = finding_inspector(app, cx, issues, endpoints, size);

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(sev_row)
        .child(ui::divider(t))
        .child(col().w_full().grow(1.0).h(0.0).child(list_col))
        .child(ui::divider(t))
        .child(col().w_full().grow(1.0).h(0.0).child(inspector))
}

fn finding_inspector(
    app: &App,
    cx: &Cx,
    issues: &[AuditIssue],
    endpoints: &[EndpointFinding],
    size: Size,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scans;

    let Some(sel) = s.selected_finding else {
        return ui::empty_state(
            cx,
            "scans-inspector-empty",
            "Select an issue",
            Some("Click an issue or finding above to view its evidence and proof HTTP exchange."),
            None,
        );
    };

    let mut summary_box = col()
        .key("scans-finding-meta")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(space::XS);

    let proof_tid: Option<i64>;

    match sel {
        SelectedFinding::AuditIssue(idx) => {
            let Some(issue) = issues.get(idx) else {
                return ui::empty_state(
                    cx,
                    "scans-inspector-none",
                    "Issue unavailable",
                    None,
                    None,
                );
            };
            proof_tid = issue.traffic_ids.first().copied();
            summary_box = summary_box
                .child(
                    wrap_row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(role::body_strong(t, issue.title.clone()))
                        .child(ui::tag(
                            cx,
                            issue.severity.clone(),
                            severity_tone(&issue.severity),
                        ))
                        .child(ui::tag(
                            cx,
                            confidence_label(issue.confidence),
                            Tone::Neutral,
                        )),
                )
                .child(role::body(t, issue.detail.clone()));
            if !issue.payload.is_empty() {
                let payload_str = format!("Payload: {}", issue.payload);
                summary_box = summary_box.child(
                    role::data(t, payload_str.clone())
                        .tooltip(payload_str)
                        .min_w(0.0),
                );
            }
            if let Some(custom_id) = &issue.custom_id {
                summary_box = summary_box.child(role::caption(
                    t,
                    format!("Custom YAML template: {custom_id}"),
                ));
            }
            if let Some(fid) = &issue.finding_id {
                summary_box =
                    summary_box.child(role::caption(t, format!("Saved to Findings as {fid}")));
            }
            if let Some(detail) = &s.proof_detail {
                for (before, matched, after) in
                    evidence_snippets(&detail.response_text, &issue.evidence, 60)
                {
                    let snip = format!("Evidence: {before}[{matched}]{after}");
                    summary_box = summary_box
                        .child(role::data_muted(t, snip.clone()).tooltip(snip).min_w(0.0));
                }
            } else if !issue.evidence.is_empty() {
                let ev = format!("Evidence: {}", issue.evidence.join(" | "));
                summary_box =
                    summary_box.child(role::data_muted(t, ev.clone()).tooltip(ev).min_w(0.0));
            }
        }
        SelectedFinding::EndpointFinding(idx) => {
            let Some(finding) = endpoints.get(idx) else {
                return ui::empty_state(
                    cx,
                    "scans-inspector-ep-none",
                    "Finding unavailable",
                    None,
                    None,
                );
            };
            proof_tid = finding.traffic_id;
            let sev_str = severity_name_from_api(finding.severity);
            let meta = if finding.cwe.is_empty() {
                format!("{} · {}", finding.category, finding.rule_id)
            } else {
                format!(
                    "{} · {} · {}",
                    finding.category, finding.cwe, finding.rule_id
                )
            };
            summary_box = summary_box
                .child(
                    wrap_row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(role::body_strong(t, finding.title.clone()))
                        .child(ui::tag(cx, sev_str.clone(), severity_tone(&sev_str)))
                        .child(role::caption(t, meta.clone()).tooltip(meta).min_w(0.0)),
                )
                .child(
                    role::data(t, finding.evidence.clone())
                        .tooltip(finding.evidence.clone())
                        .min_w(0.0),
                );
            if !finding.remediation.is_empty() {
                summary_box =
                    summary_box.child(role::body(t, format!("Fix: {}", finding.remediation)));
            }
            if let Some(fid) = &finding.finding_id {
                summary_box =
                    summary_box.child(role::caption(t, format!("Saved to Findings as {fid}")));
            }
        }
    }

    let exchange_view = if let Some(err) = &s.proof_error {
        col()
            .w_full()
            .grow(1.0)
            .pad(tk.inset)
            .child(Banner::callout("scans-proof-err", Tone::Danger, err.clone()).build(cx))
    } else if proof_tid.is_none() {
        ui::empty_state(
            cx,
            "scans-proof-none",
            "No proof exchange recorded",
            None,
            None,
        )
    } else {
        let (req_text, resp_text) = match &s.proof_detail {
            Some(d) => (d.request_text.clone(), d.response_text.clone()),
            None => (
                "Loading proof request…".to_string(),
                "Loading proof response…".to_string(),
            ),
        };
        let key_id = proof_tid.unwrap_or(0);
        let req_panel = col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(ui::section_header(
                cx,
                "scans-proof-req-head",
                "Request",
                [],
            ))
            .child(ui::code_editor(
                cx,
                &format!("scans-proof-req-{key_id}"),
                CodeEditor::new(
                    format!("scans-proof-req-code-{key_id}"),
                    "Proof request",
                    req_text,
                )
                .language("http")
                .read_only(true),
            ));
        let resp_panel = col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(ui::section_header(
                cx,
                "scans-proof-resp-head",
                "Response",
                [],
            ))
            .child(ui::code_editor(
                cx,
                &format!("scans-proof-resp-{key_id}"),
                CodeEditor::new(
                    format!("scans-proof-resp-code-{key_id}"),
                    "Proof response",
                    resp_text,
                )
                .language("http")
                .read_only(true),
            ));

        if size == Size::Compact {
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(req_panel)
                .child(ui::divider(t))
                .child(resp_panel)
        } else {
            row()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(col().w(0.0).grow(1.0).h_full().child(req_panel))
                .child(ui::vdivider(t))
                .child(col().w(0.0).grow(1.0).h_full().child(resp_panel))
        }
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(summary_box)
        .child(ui::divider(t))
        .child(exchange_view)
}

fn discovered_view(cx: &Cx, summary: &ScanTaskSummary, detail: Option<&ScanTaskDetail>) -> El<App> {
    let Some(detail) = detail else {
        return ui::empty_state(
            cx,
            "scans-disc-loading",
            "Loading scan details…",
            None,
            None,
        );
    };

    match summary.kind {
        ScanKind::Discovery => discovered_paths_view(cx, &detail.discovered),
        ScanKind::ParamDiscovery => discovered_params_view(cx, &detail.params),
        ScanKind::BrowserCrawl | ScanKind::BrowserCrawlAndAudit => {
            browser_report_view(cx, detail.browser.as_ref())
        }
        ScanKind::Crawl | ScanKind::CrawlAndAudit => crawl_report_view(cx, detail.crawl.as_ref()),
        ScanKind::Api | ScanKind::Desync => {
            endpoint_findings_summary_view(cx, &detail.endpoint_findings)
        }
        ScanKind::Audit => audit_targets_view(cx, detail),
    }
}

fn discovered_paths_view(cx: &Cx, items: &[DiscoveredPath]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    if items.is_empty() {
        return ui::empty_state(
            cx,
            "scans-disc-paths-empty",
            "No paths discovered yet",
            Some(
                "Files and directories that respond differently from soft-404 baselines appear here.",
            ),
            None,
        );
    }
    let mut list = col()
        .key("scans-disc-paths")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();
    for (idx, item) in items.iter().enumerate() {
        let status_color = theme::status_color(t, Some(item.status));
        let url_line = match &item.location {
            Some(loc) => format!("{} -> {loc}", item.url),
            None => item.url.clone(),
        };
        let kind_tag = if item.is_directory { "dir" } else { "file" };
        list = list
            .child(
                row()
                    .key(format!("scans-path-{idx}"))
                    .w_full()
                    .shrink(0.0)
                    .h(tk.row_h)
                    .pad_xy(tk.inset, 0.0)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(role::data(t, item.status.to_string()).color(status_color))
                    .child(
                        role::data(t, url_line.clone())
                            .tooltip(url_line)
                            .min_w(0.0)
                            .grow(1.0),
                    )
                    .child(role::figure(t, format!("{} B", item.length)))
                    .child(ui::tag(cx, kind_tag, Tone::Neutral)),
            )
            .child(ui::divider(t));
    }
    list
}

fn discovered_params_view(cx: &Cx, params: &[DiscoveredParam]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    if params.is_empty() {
        return ui::empty_state(
            cx,
            "scans-disc-params-empty",
            "No hidden parameters discovered yet",
            Some(
                "Candidate query, header, and body parameter names that alter responses appear here.",
            ),
            None,
        );
    }
    let mut list = col()
        .key("scans-disc-params")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();
    for (idx, param) in params.iter().enumerate() {
        let req_str = format!("{} {}", param.method, param.url);
        list = list
            .child(
                col()
                    .key(format!("scans-param-row-{idx}"))
                    .w_full()
                    .shrink(0.0)
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::XS)
                    .child(
                        row()
                            .w_full()
                            .gap(tk.gap)
                            .align(Align::Center)
                            .child(ui::tag(
                                cx,
                                format_param_location(param.location),
                                Tone::Neutral,
                            ))
                            .child(role::body_strong(t, param.name.clone()))
                            .child(ui::tag(cx, param.reason.clone(), Tone::Warning))
                            .child(
                                role::caption(t, param.detail.clone())
                                    .tooltip(param.detail.clone())
                                    .min_w(0.0)
                                    .grow(1.0),
                            ),
                    )
                    .child(
                        role::data_muted(t, req_str.clone())
                            .tooltip(req_str)
                            .min_w(0.0),
                    ),
            )
            .child(ui::divider(t));
    }
    list
}

fn crawl_report_view(cx: &Cx, report: Option<&CrawlReport>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(report) = report else {
        return ui::empty_state(
            cx,
            "scans-crawl-empty",
            "Crawl report not ready yet",
            Some("Discovered URLs and HTML forms appear once the crawl phase completes."),
            None,
        );
    };

    let summary_str = format!(
        "{} pages crawled · {} URLs · {} forms · {} out-of-scope skipped{}",
        report.pages_crawled,
        report.discovered_urls.len(),
        report.forms_discovered.len(),
        report.skipped_out_of_scope,
        if report.truncated {
            " · limit reached"
        } else {
            ""
        }
    );

    let mut out = col()
        .key("scans-crawl-report")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .child(
            role::caption(t, summary_str.clone())
                .tooltip(summary_str)
                .min_w(0.0),
        )
        .child(role::body_strong(
            t,
            format!("Discovered URLs ({})", report.discovered_urls.len()),
        ));

    if report.discovered_urls.is_empty() {
        out = out.child(role::caption(t, "No URLs discovered."));
    } else {
        for (idx, url) in report.discovered_urls.iter().enumerate() {
            out = out.child(
                role::data(t, url.clone())
                    .key(format!("scans-crawl-url-{idx}"))
                    .tooltip(url.clone())
                    .min_w(0.0),
            );
        }
    }

    out = out.child(ui::divider(t)).child(role::body_strong(
        t,
        format!("Discovered Forms ({})", report.forms_discovered.len()),
    ));
    if report.forms_discovered.is_empty() {
        out = out.child(role::caption(t, "No forms discovered."));
    } else {
        for (idx, form) in report.forms_discovered.iter().enumerate() {
            let line = format!(
                "{} {} ({})",
                form.method.to_ascii_uppercase(),
                form.action_url,
                form.field_names.join(", ")
            );
            out = out.child(
                role::data(t, line.clone())
                    .key(format!("scans-crawl-form-{idx}"))
                    .tooltip(line)
                    .min_w(0.0),
            );
        }
    }
    out
}

fn browser_report_view(cx: &Cx, report: Option<&BrowserCrawlReport>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(report) = report else {
        return ui::empty_state(
            cx,
            "scans-browser-empty",
            "No browser crawl report yet",
            Some(
                "Visited pages, XHR/fetch calls, forms, and DOM sink hits appear once browser crawl finishes.",
            ),
            None,
        );
    };

    let summary_str = format!(
        "{} pages · {} XHR/fetch · {} forms · {} DOM hits · {} out-of-scope skipped{}",
        report.pages.len(),
        report.script_requests.len(),
        report.forms.len(),
        report.dom_hits.len(),
        report.skipped_out_of_scope,
        if report.truncated {
            " · limit reached"
        } else {
            ""
        }
    );

    let mut out = col()
        .key("scans-browser-report")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .child(
            role::caption(t, summary_str.clone())
                .tooltip(summary_str)
                .min_w(0.0),
        )
        .child(role::body_strong(
            t,
            format!("Pages ({})", report.pages.len()),
        ));

    for (idx, page) in report.pages.iter().enumerate() {
        let line = format!("[d={}] {} — {}", page.depth, page.url, page.title);
        out = out.child(
            role::data(t, line.clone())
                .key(format!("scans-bp-{idx}"))
                .tooltip(line)
                .min_w(0.0),
        );
    }

    out = out.child(ui::divider(t)).child(role::body_strong(
        t,
        format!("XHR / Fetch Calls ({})", report.script_requests.len()),
    ));
    for (idx, req) in report.script_requests.iter().enumerate() {
        let line = format!(
            "[{}] {} {} (from {})",
            req.kind, req.method, req.url, req.page_url
        );
        out = out.child(
            role::data(t, line.clone())
                .key(format!("scans-bxhr-{idx}"))
                .tooltip(line)
                .min_w(0.0),
        );
    }

    out = out.child(ui::divider(t)).child(role::body_strong(
        t,
        format!("Forms ({})", report.forms.len()),
    ));
    for (idx, form) in report.forms.iter().enumerate() {
        let line = format!(
            "{} {} ({})",
            form.method,
            form.action,
            form.fields.join(", ")
        );
        out = out.child(
            role::data(t, line.clone())
                .key(format!("scans-bform-{idx}"))
                .tooltip(line)
                .min_w(0.0),
        );
    }

    out = out.child(ui::divider(t)).child(role::body_strong(
        t,
        format!("DOM Sink Hits ({})", report.dom_hits.len()),
    ));
    for (idx, hit) in report.dom_hits.iter().enumerate() {
        let line = format!(
            "{} <- {} at {} (unencoded: {})",
            hit.sink, hit.source, hit.page_url, hit.unencoded
        );
        out = out.child(
            role::data(t, line.clone())
                .key(format!("scans-bdom-{idx}"))
                .tooltip(line)
                .min_w(0.0),
        );
    }
    out
}

fn endpoint_findings_summary_view(cx: &Cx, findings: &[EndpointFinding]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    if findings.is_empty() {
        return ui::empty_state(
            cx,
            "scans-ep-disc-empty",
            "No endpoint findings yet",
            Some("API schema checks, CORS/GraphQL probes, and smuggling findings appear here."),
            None,
        );
    }
    let mut list = col()
        .key("scans-ep-disc-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();
    for (idx, f) in findings.iter().enumerate() {
        let sev = severity_name_from_api(f.severity);
        let req_line = format!("{} {} · {} · {}", f.method, f.url, f.category, f.rule_id);
        list = list
            .child(
                col()
                    .key(format!("scans-ep-disc-{idx}"))
                    .w_full()
                    .shrink(0.0)
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::XS)
                    .child(
                        row()
                            .w_full()
                            .gap(tk.gap)
                            .align(Align::Center)
                            .child(ui::tag(cx, sev.clone(), severity_tone(&sev)))
                            .child(
                                role::body_strong(t, f.title.clone())
                                    .tooltip(f.title.clone())
                                    .min_w(0.0)
                                    .grow(1.0),
                            ),
                    )
                    .child(
                        role::data_muted(t, req_line.clone())
                            .tooltip(req_line)
                            .min_w(0.0),
                    )
                    .child(
                        role::data(t, f.evidence.clone())
                            .tooltip(f.evidence.clone())
                            .min_w(0.0),
                    ),
            )
            .child(ui::divider(t));
    }
    list
}

fn audit_targets_view(cx: &Cx, detail: &ScanTaskDetail) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut out = col()
        .key("scans-audit-targets")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS)
        .child(role::body_strong(t, "Configured audit targets"));

    for (idx, url) in detail.spec.seeds.iter().enumerate() {
        out = out.child(
            role::data(t, format!("GET {url}"))
                .key(format!("scans-audit-seed-{idx}"))
                .tooltip(url.clone())
                .min_w(0.0),
        );
    }
    for (idx, tid) in detail.spec.traffic_ids.iter().enumerate() {
        out = out.child(
            role::data_muted(t, format!("History exchange #{tid}"))
                .key(format!("scans-audit-tid-{idx}")),
        );
    }
    for (idx, req) in detail.spec.requests.iter().enumerate() {
        let line = format!("{} {}", req.method, req.url);
        out = out.child(
            role::data(t, line.clone())
                .key(format!("scans-audit-req-{idx}"))
                .tooltip(line)
                .min_w(0.0),
        );
    }
    out
}

fn live_log_view(cx: &Cx, detail: Option<&ScanTaskDetail>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let lines: &[ScanLogLine] = detail.map_or(&[], |d| d.log.as_slice());
    if lines.is_empty() {
        return ui::empty_state(
            cx,
            "scans-log-empty",
            "No log entries yet",
            Some("Timestamped scan activity, progress milestones, and errors stream here."),
            None,
        );
    }

    let mut out = col()
        .key("scans-live-log")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .fill(color::well(t))
        .pad_xy(tk.inset, space::SM)
        .gap(space::XS);

    for line in lines {
        let ts = format_time_ms(line.time_ms);
        out = out.child(
            row()
                .key(format!("scans-log-{}", line.seq))
                .w_full()
                .shrink(0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .child(role::data_muted(t, ts))
                .child(ui::tag(cx, line.level.clone(), log_level_tone(&line.level)))
                .child(
                    role::data(t, line.message.clone())
                        .tooltip(line.message.clone())
                        .min_w(0.0)
                        .grow(1.0),
                ),
        );
    }
    out
}

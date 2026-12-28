//! Passive alerts: what the passive checks saw on proxied and replayed exchanges, a table beside
//! the chosen alert over the exchange it was raised on (the shared message pair), with Promote
//! to turn an alert into a finding.

use domain::PassiveAlertRecord;
use weft::kit::{ContextMenu, MenuOption, Tone};
use weft::{Align, Builtin, ContextEvent, Cursor, Cx, El, col, row};

use super::model::filter_passive_alerts;
use super::words::severity_key;
use super::{Master, evidence, issues_placeholder, reload, select_alert};
use crate::App;
use crate::panes::message::{self, MenuKind, Message};
use ui::{self, FadeScroll, Kind, Size, Tokens, grid, space, text as role};

pub(super) fn promote_passive(app: &mut App, alert_id: i64) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        host.findings_promote_passive(alert_id),
        |app, _, result| match result {
            Ok((rec, created)) => {
                app.toast(
                    Tone::Success,
                    if created {
                        app.format(
                            "findings.passive.promoted_toast",
                            &[("title", &rec.title), ("id", &rec.id)],
                        )
                    } else {
                        app.format("findings.passive.linked_toast", &[("id", &rec.id)])
                    },
                );
                reload(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("findings.passive.promote_failed", &[("error", &e)]),
            ),
        },
    );
}

/// The columns: the alert takes the room; its rule and location leave a narrow table, the rule
/// first.
fn cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; 5] {
    [
        grid::Col::text(cx.text("findings.field.severity"), 84.0),
        grid::Col::fill(cx.text("findings.passive.alert"), 120.0),
        grid::Col::text(cx.text("findings.field.location"), 220.0).drops(1),
        grid::Col::text(cx.text("findings.passive.rule"), 168.0).drops(2),
        grid::Col::text("", 44.0),
    ]
}

/// The message menu on `msg`, at the pointer.
fn open_message_menu(app: &mut App, msg: Message, ev: ContextEvent) {
    app.findings.menu_message = Some(msg);
    app.findings.message_menu.open_at(ev.at);
}

/// A passive alert's exchange, when it has one.
fn alert_message(alert: &PassiveAlertRecord) -> Option<Message> {
    let id = alert.traffic_id?;
    Some(Message {
        url: format!("{}{}", alert.host, alert.path),
        host: alert.host.clone(),
        record: Some(id),
        source: "Findings".to_string(),
        ..Message::default()
    })
}

/// The header's tools of Passive alerts: the search and how many it lists.
pub(super) fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let f = &app.findings;
    let tools = ui::header_tools("findings-passive-bar").tool(
        "findings-refresh",
        cx.text("ui.refresh"),
        Builtin::Refresh,
        f.loading,
        |app: &mut App, _| app.refreshing(super::reload),
    );
    if f.passive_alerts.is_empty() {
        return tools;
    }
    let visible = filter_passive_alerts(&f.passive_alerts, &f.passive_search).len();
    let count = if visible == f.passive_alerts.len() {
        cx.plural(
            "findings.count.alerts",
            visible as f64,
            &[("count", &visible)],
        )
    } else {
        cx.format(
            "findings.count.shown_of",
            &[("shown", &visible), ("total", &f.passive_alerts.len())],
        )
    };
    tools
        .search(
            "findings-passive-search",
            cx.text("findings.passive.search"),
            &f.passive_search,
            |app: &mut App, v| {
                app.findings.passive_search = v;
                super::sync_exchange(app);
            },
        )
        .count(count)
}

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    let visible = filter_passive_alerts(&f.passive_alerts, &f.passive_search);

    let content = if let Some(stand_in) = issues_placeholder(app, cx) {
        stand_in
    } else if visible.is_empty() {
        ui::empty_state(
            cx,
            "findings-passive-empty",
            if f.passive_alerts.is_empty() {
                cx.text("findings.passive.empty_title")
            } else {
                cx.text("findings.passive.no_match")
            },
            Some(if f.passive_alerts.is_empty() {
                cx.text("findings.passive.empty_help")
            } else {
                cx.text("findings.passive.no_match_help")
            }),
            None,
        )
    } else {
        let selected = f
            .selected_alert
            .and_then(|id| visible.iter().find(|a| a.id == id))
            .copied();
        Master {
            key: "findings-passive",
            share: 0.3,
            list_px: None,
            size,
            width,
            list: (&f.passive_split, |s| &mut s.findings.passive_split),
            detail: (&f.passive_detail_split, |s| {
                &mut s.findings.passive_detail_split
            }),
        }
        .build(
            app,
            cx,
            |w| table(app, cx, &visible, w),
            |_| alert(cx, selected),
            |w| {
                selected.map(|_| {
                    ui::part("findings-evidence")
                        .title(cx.text("findings.passive.exchange"))
                        .body([evidence::exchange_pair(
                            app,
                            cx,
                            w,
                            cx.text("findings.passive.no_exchange"),
                        )])
                        .build(t)
                })
            },
        )
        .w_full()
        .grow(1.0)
        .h(0.0)
    };

    col().w_full().grow(1.0).h(0.0).child(content)
}

fn table(app: &App, cx: &Cx, visible: &[&PassiveAlertRecord], width: f32) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    let ink = grid::Ink::of(t);
    let cols = cols(cx);
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows: Vec<El<App>> = visible
        .iter()
        .map(|alert| {
            let aid = alert.id;
            let loc = format!("{}{}", alert.host, alert.path);
            let action = match &alert.promoted_finding_id {
                // One glyph a row: a worded button on every row of a long table outweighs it.
                Some(fid) => weft::icon(Builtin::Check)
                    .size(Tokens::of(t).icon)
                    .color(ink.muted)
                    .el()
                    .label(cx.text("findings.passive.promoted"))
                    .tooltip(cx.format("findings.passive.promoted_tip", &[("id", &fid)])),
                None => ui::chrome_button(
                    &format!("findings-promote-{aid}"),
                    cx.text("findings.passive.promote_a"),
                    Builtin::ArrowUp,
                )
                .on_press(move |app: &mut App, _| promote_passive(app, aid))
                .build(cx)
                .tooltip(cx.text("findings.passive.promote_a")),
            };
            let mut line = table
                .row(
                    f.selected_alert == Some(aid),
                    [
                        Some(ui::tag(
                            cx,
                            cx.text(severity_key(&alert.severity)),
                            ui::tool::severity_tone(&alert.severity),
                        )),
                        Some(grid::words(&ink, alert.title.clone(), ink.body)),
                        Some(grid::data(&ink, loc.clone(), ink.body).tooltip(loc)),
                        Some(
                            grid::data(&ink, alert.rule_id.clone(), ink.muted)
                                .tooltip(alert.rule_id.clone()),
                        ),
                        Some(action),
                    ],
                )
                .key(format!("findings-passive-row-{aid}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| select_alert(app, aid))
                .tooltip(alert.evidence.clone());
            if let Some(msg) = alert_message(alert) {
                line = line.on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                    select_alert(app, aid);
                    open_message_menu(app, msg.clone(), ev);
                });
            }
            line
        })
        .collect();
    let list = table.list(
        cx,
        "findings-passive-table",
        "findings-passive-list",
        rows,
        None,
    );
    let items = f
        .menu_message
        .as_ref()
        .map(|m| {
            message::menu(
                app,
                cx,
                m,
                MenuKind::default().extra(
                    f.selected_alert
                        .into_iter()
                        .map(|aid| {
                            MenuOption::new(cx.text("findings.passive.promote_to"))
                                .on_press(move |app: &mut App, _| promote_passive(app, aid))
                        })
                        .collect(),
                ),
            )
        })
        .unwrap_or_default();
    let list = ContextMenu::new("findings-passive-menu", list.w_full().grow(1.0).h(0.0))
        .items(items)
        .bind(&f.message_menu, |s: &mut App| &mut s.findings.message_menu)
        .build(cx);
    ui::part("findings-passive-list-part").body([list]).build(t)
}

/// The chosen alert: its title, rule, location and the evidence the check saw, Promote in the
/// strip.
fn alert(cx: &Cx, alert: Option<&PassiveAlertRecord>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(alert) = alert else {
        return ui::part("findings-alert")
            .title(cx.text("findings.passive.alert"))
            .body([ui::empty_state(
                cx,
                "findings-alert-empty",
                cx.text("findings.passive.choose"),
                Some(cx.text("findings.passive.choose_help")),
                None,
            )])
            .build(t);
    };
    let aid = alert.id;
    let promote = match &alert.promoted_finding_id {
        Some(fid) => ui::tag(cx, cx.text("findings.passive.promoted"), Tone::Success)
            .tooltip(cx.format("findings.passive.finding_tip", &[("id", &fid)])),
        None => ui::button(
            cx,
            "findings-alert-promote",
            cx.text("findings.passive.promote"),
            Kind::Quiet,
        )
        .on_press(move |app: &mut App, _| promote_passive(app, aid))
        .build(cx),
    };
    let strip = ui::part::title_strip(
        t,
        "findings-alert-strip",
        Some(&alert.title),
        None,
        None,
        [promote],
    );
    let body = col()
        .key("findings-passive-detail")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            row()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    cx.text(severity_key(&alert.severity)),
                    ui::tool::severity_tone(&alert.severity),
                ))
                .child(role::data_muted(t, alert.rule_id.clone()))
                .children(
                    alert
                        .traffic_id
                        .map(|id| role::data_muted(t, format!("#{id}"))),
                ),
        )
        .child(role::data(t, format!("{}{}", alert.host, alert.path)))
        .child(role::body(t, alert.evidence.clone()));
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-passive-detail-scroll", ui::Surface::Island)
        .child(body);
    ui::part("findings-alert")
        .bar(strip)
        .body([scroll])
        .build(t)
}

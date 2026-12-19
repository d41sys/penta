//! Passive alerts: what the passive checks saw on proxied and replayed exchanges, a table beside
//! the chosen alert over the exchange it was raised on (the shared message pair), with Promote
//! to turn an alert into a finding.

use domain::PassiveAlertRecord;
use weft::kit::{ContextMenu, MenuOption, Tone};
use weft::{Align, Builtin, ContextEvent, Cursor, Cx, El, col, row};

use super::model::{SEVERITIES, filter_passive_alerts, severity_bucket};
use super::{Master, evidence, issues_placeholder, reload, select_alert};
use crate::App;
use crate::panes::message::{self, MenuKind, Message};
use ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid, space, text as role, text_w};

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
                        format!("Promoted {} to Findings ({}).", rec.title, rec.id)
                    } else {
                        format!("Linked passive alert to existing finding {}.", rec.id)
                    },
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Promote failed: {e}")),
        },
    );
}

/// The columns: the alert takes the room; its rule and location leave a narrow table, the rule
/// first.
const COLS: [grid::Col<'static>; 5] = [
    grid::Col::text("Severity", 84.0),
    grid::Col::fill("Alert", 120.0),
    grid::Col::text("Location", 220.0).drops(1),
    grid::Col::text("Rule", 168.0).drops(2),
    grid::Col::text("", 44.0),
];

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

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let visible = filter_passive_alerts(&f.passive_alerts, &f.passive_search);

    let search_w = (width * 0.36).clamp(200.0, 360.0);
    let search = ui::field(
        cx,
        "findings-passive-search",
        "Search passive alerts",
        f.passive_search.clone(),
    )
    .placeholder("Search rule, host, path, severity…")
    .on_change(|app: &mut App, _, v| {
        app.findings.passive_search = v;
        super::sync_exchange(app);
    })
    .build(cx)
    .w(search_w);
    let count_words = if visible.len() == f.passive_alerts.len() {
        ui::count_label(visible.len(), "alert", "alerts")
    } else {
        format!("{} of {}", visible.len(), f.passive_alerts.len())
    };
    let count_w = text_w(tk.text.label.size, &count_words) + space::XS;
    let toolbar = ui::toolbar("findings-passive-bar", width)
        .start(Item::new(search, search_w))
        .end(Item::new(
            role::label(t, count_words)
                .key("findings-passive-count")
                .tabular_nums(),
            count_w,
        ))
        .build(app, cx);

    let content = if let Some(stand_in) = issues_placeholder(app, cx) {
        stand_in
    } else if visible.is_empty() {
        ui::empty_state(
            cx,
            "findings-passive-empty",
            if f.passive_alerts.is_empty() {
                "No passive alerts yet"
            } else {
                "No alerts match"
            },
            Some(if f.passive_alerts.is_empty() {
                "Every proxied or replayed exchange is checked for missing security headers, permissive CORS, weak cookies, stack traces and exposed tokens."
            } else {
                "Clear the search to see every alert."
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
                    evidence::Evidence::Pair(
                        ui::part("findings-evidence")
                            .title("Exchange")
                            .body([evidence::exchange_pair(
                                app,
                                cx,
                                w,
                                "This alert has no exchange recorded.",
                            )])
                            .build(t),
                    )
                })
            },
        )
        .w_full()
        .grow(1.0)
        .h(0.0)
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar)
        .child(content)
}

fn table(app: &App, cx: &Cx, visible: &[&PassiveAlertRecord], width: f32) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    let ink = grid::Ink::of(t);
    let table = grid::Table::new(&ink, &COLS).fit(width);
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
                    .label("Promoted")
                    .tooltip(format!("Promoted: finding {fid}")),
                None => ui::chrome_button(
                    &format!("findings-promote-{aid}"),
                    "Promote to a finding",
                    Builtin::ArrowUp,
                )
                .on_press(move |app: &mut App, _| promote_passive(app, aid))
                .build(cx)
                .tooltip("Promote to a finding"),
            };
            let mut line = table
                .row(
                    f.selected_alert == Some(aid),
                    [
                        Some(ui::tag(
                            cx,
                            SEVERITIES[severity_bucket(&alert.severity)],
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
                            MenuOption::new("Promote to finding")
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
            .title("Alert")
            .body([ui::empty_state(
                cx,
                "findings-alert-empty",
                "Choose an alert",
                Some("What the check saw and the exchange it saw it on show here."),
                None,
            )])
            .build(t);
    };
    let aid = alert.id;
    let promote = match &alert.promoted_finding_id {
        Some(fid) => ui::tag(cx, "Promoted", Tone::Success).tooltip(format!("Finding {fid}")),
        None => ui::button(cx, "findings-alert-promote", "Promote", Kind::Quiet)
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
                    SEVERITIES[severity_bucket(&alert.severity)],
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

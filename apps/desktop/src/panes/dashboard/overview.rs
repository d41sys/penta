//! The Overview sub-tab: a few strong figures, then the kit's charts in parts (traffic over
//! time, status classes, response times, methods, hosts, tools, findings by severity and the
//! remediation trend), then the remediation and LLM usage tables.

use weft::kit::{BreakdownItem, BreakdownList, ChartSwatch, StatCard, Tone};
use weft::{Align, Cx, El, TextAlign, col, el, row};

use super::model::{RemediationMetrics, format_tokens, format_usd};
use super::{charts, placeholder};
use crate::App;
use crate::panes::Pane;
use crate::panes::findings::{DAY_MS, mttr_days};
use ui::{self, FadeScroll, Kind, Size, Tokens, grid, space, text as role};

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    if let Some(stand_in) = placeholder(app, cx, "overview") {
        return stand_in;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.dashboard;
    let a = &d.analytics;
    let sev = a.findings_by_severity;
    if a.traffic_count == 0
        && a.findings_total == 0
        && a.llm_turns_total == 0
        && a.command_audits_count == 0
        && a.passive_alerts_count == 0
        && a.coverage_count == 0
        && a.hypotheses_total == 0
        && d.goals.is_empty()
    {
        return ui::empty_state(
            cx,
            "dashboard-overview-empty",
            "Nothing to analyse yet",
            Some("Traffic, findings, remediation and model cost show here as the work goes on."),
            Some(
                ui::button(
                    cx,
                    "dashboard-overview-start",
                    "Open HTTP history",
                    Kind::Primary,
                )
                .on_press(|app: &mut App, act| app.open_pane(act, Pane::History))
                .build(cx),
            ),
        );
    }
    let proven = d
        .goals
        .iter()
        .filter(|g| g.status.eq_ignore_ascii_case("proven"))
        .count();
    let series = charts::series(t, &a.traffic);
    let errors: u64 = series
        .status_classes
        .iter()
        .skip(3)
        .take(2)
        .map(|g| g.total())
        .sum();

    let mut traffic = StatCard::new("Exchanges", a.traffic_count.to_string())
        .caption(format!("{errors} answered 4xx or 5xx"));
    if series.over_time.len() > 1 {
        traffic = traffic.sparkline(
            series.over_time.iter().map(|g| g.total() as f64),
            Tone::Neutral,
        );
    }
    let mut findings = StatCard::new("Findings", a.findings_total.to_string()).caption(format!(
        "{} verified, {}",
        a.findings_verified,
        ui::count_label(a.passive_alerts_count, "passive alert", "passive alerts")
    ));
    if sev.critical > 0 {
        findings = findings.delta(format!("{} critical", sev.critical), Tone::Danger);
    }
    let goals =
        StatCard::new("Goals proven", format!("{proven}/{}", d.goals.len())).caption(format!(
            "{} of {} hypotheses open, {} covered",
            a.hypotheses_open, a.hypotheses_total, a.coverage_count
        ));
    let cost = StatCard::new("LLM cost", format_usd(a.llm_estimated_cost_usd)).caption(format!(
        "{} tokens, {}",
        format_tokens(a.llm_total_tokens()),
        ui::count_label(a.llm_turns_total, "turn", "turns")
    ));
    let figures: [(&str, El<App>); 4] = [
        ("dashboard-kpi-traffic", traffic.build(cx)),
        ("dashboard-kpi-findings", findings.build(cx)),
        ("dashboard-kpi-goals", goals.build(cx)),
        ("dashboard-kpi-llm", cost.build(cx)),
    ];
    let per_row = if size == Size::Compact { 2 } else { 4 };
    let mut cards = col()
        .key("dashboard-kpi-row")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap);
    let mut figures = figures.into_iter().peekable();
    while figures.peek().is_some() {
        let mut line = row().w_full().gap(tk.gap);
        for (key, card) in figures.by_ref().take(per_row) {
            line = line.child(
                col()
                    .key(key)
                    .w(0.0)
                    .min_w(0.0)
                    .grow(1.0)
                    .child(card.grow(1.0)),
            );
        }
        cards = cards.child(line);
    }

    let mut page = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dashboard-overview-scroll", ui::Surface::Island)
        .child(cards)
        .child(charts::view(
            app,
            cx,
            size,
            &series,
            a.traffic.bin_ms,
            severity_part(app, cx),
        ));
    if d.remediation.findings > 0 {
        let inner = if size == Size::Compact {
            width
        } else {
            (width - 1.0) / 2.0
        };
        let per_line = if size == Size::Compact { 1 } else { 2 };
        page = page.child(ui::chart::tiles(
            cx,
            "dashboard-remediation-block",
            vec![
                trend_part(app, cx, &d.remediation),
                mttr_part(cx, &d.remediation, inner),
            ],
            per_line,
        ));
    }
    page.child(llm_part(app, cx, width))
}

/// A chart's card: its title in the strip, the chart inset under it.
pub(super) fn card(cx: &Cx, key: &str, title: &str, body: El<App>) -> El<App> {
    padded(cx, key, title, body, Tokens::of(cx.theme()).inset)
}

/// The kit's list rows bring this much inset of their own.
const KIT_ROW_INSET: f32 = 10.0;

/// A [`card`] of the kit's list rows, whose words then start on the card's inset.
pub(super) fn rows_card(cx: &Cx, key: &str, title: &str, body: El<App>) -> El<App> {
    let pad = Tokens::of(cx.theme()).inset - KIT_ROW_INSET;
    padded(cx, key, title, body, pad)
}

fn padded(cx: &Cx, key: &str, title: &str, body: El<App>, pad: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    ui::part(key)
        .title(title)
        .body([row().w_full().pad_xy(pad, tk.block).child(body)])
        .build(t)
}

/// Words in a chart's place when it has nothing to draw.
pub(super) fn nothing(cx: &Cx, key: &str, words: &str) -> El<App> {
    let t = cx.theme();
    role::body(t, words)
        .key(key)
        .color(t.colors.text_muted)
        .w_full()
}

/// Findings per severity: the swatch, the name, the bar and the count in columns.
fn severity_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let sev = app.dashboard.analytics.findings_by_severity;
    let empty = sev.total() == 0;
    let body = if empty {
        col()
            .w_full()
            .gap(space::SM)
            .align(Align::Start)
            .child(nothing(
                cx,
                "dashboard-severity-empty",
                "No findings yet. Severity, time to fix and overdue findings show once one is recorded.",
            ))
            .child(
                ui::button(cx, "dashboard-remediation-open", "Open Findings", Kind::Quiet)
                    .on_press(|app: &mut App, act| app.open_pane(act, Pane::Findings))
                    .build(cx),
            )
    } else {
        let levels = [
            ("Critical", sev.critical, t.colors.danger),
            ("High", sev.high, t.colors.warning),
            ("Medium", sev.medium, t.colors.accent),
            ("Low", sev.low, t.colors.success),
            ("Info", sev.info, t.colors.text_muted),
        ];
        let list = BreakdownList::new(
            "dashboard-severity:chart",
            "Findings by severity",
            levels.map(|(name, n, ink)| {
                BreakdownItem::new(name, n as f64).prefix(ChartSwatch::new(ink).build(cx))
            }),
        )
        .sort(false)
        .color(ui::chart::ink(t))
        .framed(false)
        .build(cx);
        charts::kit("dashboard-severity", list)
    };
    let place = if empty { card } else { rows_card };
    place(cx, "dashboard-severity-block", "Findings by severity", body)
}

/// Opened and closed findings per week, with the open and overdue counts in the strip.
fn trend_part(app: &App, cx: &Cx, m: &RemediationMetrics) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let week = |ms: i64| {
        ui::utc_stamp(ms)
            .chars()
            .skip(5)
            .take(5)
            .collect::<String>()
    };
    let chart = weft::kit::LineChart::new(
        "dashboard-remediation-trend:chart",
        "Findings opened and closed per week",
        [
            weft::kit::LineSeries::new("Opened", m.weeks.iter().map(|w| w.opened as f64))
                .color(t.colors.warning)
                .bars(true),
            weft::kit::LineSeries::new("Closed", m.weeks.iter().map(|w| w.closed as f64))
                .color(t.colors.success)
                .bars(true),
        ],
    )
    .x_labels(m.weeks.iter().map(|w| week(w.start_ms)))
    .bands(true)
    .height(charts::CHART_H)
    .tooltip(true)
    .active(app.dashboard.hover_weeks)
    .on_hover(|app: &mut App, _, i| app.dashboard.hover_weeks = i)
    .framed(false)
    .build(cx);
    let open = role::label(t, format!("{} open", m.open))
        .key("dashboard-remediation-open-count")
        .color(t.colors.text_muted);
    let overdue = role::label(t, format!("{} overdue", m.overdue))
        .key("dashboard-remediation-overdue")
        .color(if m.overdue > 0 {
            t.colors.danger
        } else {
            t.colors.text_muted
        });
    ui::part("dashboard-remediation-trend-part")
        .title(format!("Opened and closed, {} weeks", m.weeks.len()))
        .actions([open, overdue])
        .body([row()
            .w_full()
            .pad_xy(tk.inset, tk.block)
            .child(charts::kit("dashboard-remediation-trend", chart))])
        .build(t)
}

/// Time to remediate per severity beside its SLA.
fn mttr_part(cx: &Cx, m: &RemediationMetrics, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let (sla_w, mttr_w, fixed_w) = (88.0, 96.0, 64.0);
    let sev_w = (width - sla_w - mttr_w - fixed_w).max(88.0);
    let widths = [sev_w, sla_w, mttr_w, fixed_w];
    let mut rows = vec![grid_head(
        t,
        [
            ("Severity", sev_w, false),
            ("SLA", sla_w, true),
            ("MTTR", mttr_w, true),
            ("Fixed", fixed_w, true),
        ],
    )];
    let slas = [
        m.sla.critical_days,
        m.sla.high_days,
        m.sla.medium_days,
        m.sla.low_days,
        m.sla.info_days,
    ];
    for (i, label) in ["Critical", "High", "Medium", "Low", "Info"]
        .iter()
        .enumerate()
    {
        let (mttr, fixed, late) = match m.mttr[i] {
            Some(x) => (
                mttr_days(x),
                x.fixed.to_string(),
                x.mean_ms > i64::from(slas[i]) * DAY_MS,
            ),
            None => ("None fixed".to_string(), "0".to_string(), false),
        };
        let cells = [
            role::label(t, *label).color(t.colors.text_body),
            grid::data(&ink, format!("{} days", slas[i]), ink.muted).text_align(TextAlign::End),
            grid::data(&ink, mttr, if late { t.colors.danger } else { ink.body })
                .text_align(TextAlign::End),
            grid::data(&ink, fixed, ink.body).text_align(TextAlign::End),
        ];
        rows.push(
            grid::row_of(
                &ink,
                false,
                None,
                0.0,
                cells
                    .into_iter()
                    .zip(widths)
                    .enumerate()
                    .map(|(d, (inner, w))| grid::cell(&ink, d, w, Some(inner))),
            )
            .key(format!("dashboard-mttr-{}", label.to_ascii_lowercase())),
        );
    }
    ui::part("dashboard-remediation-mttr")
        .title("Time to remediate")
        .body(rows)
        .build(t)
}

/// LLM turns, tokens and cost per model, and how many shell commands were risk-scored.
fn llm_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let a = &app.dashboard.analytics;
    let mut body = Vec::new();
    if a.provider_usage.is_empty() {
        body.push(row().w_full().pad_xy(tk.inset, tk.block).child(nothing(
            cx,
            "dashboard-llm-empty",
            "No LLM turns yet. An agent assessment records its model, tokens and cost here.",
        )));
    } else {
        let num_w = 104.0_f32.min((width / 6.0).max(64.0));
        let model_w = (width - 4.0 * num_w).max(160.0);
        let widths = [model_w, num_w, num_w, num_w, num_w];
        body.push(grid_head(
            t,
            [
                ("Model", model_w, false),
                ("Turns", num_w, true),
                ("Input tokens", num_w, true),
                ("Output tokens", num_w, true),
                ("Cost", num_w, true),
            ],
        ));
        for (idx, u) in a.provider_usage.iter().enumerate() {
            let name = format!("{}/{}", u.provider, u.model);
            let end = |s: String| grid::data(&ink, s, ink.body).text_align(TextAlign::End);
            let cells = [
                grid::data(&ink, name.clone(), ink.body).tooltip(name),
                end(u.turns.to_string()),
                end(format_tokens(u.prompt_tokens)),
                end(format_tokens(u.completion_tokens)),
                end(format_usd(u.estimated_cost_usd)),
            ];
            body.push(
                grid::row_of(
                    &ink,
                    false,
                    None,
                    0.0,
                    cells
                        .into_iter()
                        .zip(widths)
                        .enumerate()
                        .map(|(d, (inner, w))| grid::cell(&ink, d, w, Some(inner))),
                )
                .key(format!("dashboard-provider-{idx}")),
            );
        }
    }
    let audits = row()
        .key("dashboard-audit-block")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .align(Align::Center)
        .child(role::label(
            t,
            ui::count_label(a.command_audits_count, "command audit", "command audits"),
        ))
        .child(ui::info(
            cx,
            "dashboard-audit-info",
            "Every shell command an agent runs is parsed and risk-scored first. The Logs tab lists them.",
        ))
        .child(el().grow(1.0));
    body.push(audits);
    ui::part("dashboard-llm-block")
        .title("LLM usage by model")
        .body(body)
        .build(t)
}

/// A grid head: `(label, width, numeric)`.
pub(super) fn grid_head<'a>(
    t: &weft::Theme,
    cells: impl IntoIterator<Item = (&'a str, f32, bool)>,
) -> El<App> {
    let ink = grid::Ink::of(t);
    let cells: Vec<_> = cells
        .into_iter()
        .enumerate()
        .map(|(d, (label, w, numeric))| grid::header_cell(&ink, d, w, label, numeric))
        .collect();
    grid::head_row(&ink, 0.0, cells)
}

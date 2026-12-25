//! The Overview's traffic charts: what the store holds, counted by [`super::model`] and drawn by
//! [`ui::chart`]. A chart's series are built apart from drawing so a test can compare
//! them with the store.

use weft::kit::{BarChart, BarPoint, BreakdownItem, BreakdownList};
use weft::{Cx, El, Theme, col};

use super::model::{DURATION_BOUNDS_MS, TrafficStats};
use super::overview;
use crate::App;
use ui::chart::{self, Group};
use ui::{self, Parts, Size, Tokens, space, text as role};

/// The series of the six charts, each a list of bars in drawing order.
#[derive(Clone, Debug, PartialEq)]
pub struct Series {
    pub over_time: Vec<Group>,
    pub status_classes: Vec<Group>,
    pub methods: Vec<Group>,
    pub hosts: Vec<Group>,
    pub durations: Vec<Group>,
    pub tools: Vec<Group>,
}

/// How tall a chart's plot is.
pub const CHART_H: f32 = 128.0;

const CLASS_NAMES: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "No response"];

/// A response-time bin's name in ms, `<50`, `50-100`, ..., `1k-2.5k`, `2.5k+`.
fn duration_label(bin: usize) -> String {
    let ms = |v: u64| {
        if v >= 1000 {
            format!("{}k", v as f64 / 1000.0)
        } else {
            v.to_string()
        }
    };
    match bin {
        0 => format!("<{}", ms(DURATION_BOUNDS_MS[0])),
        n if n == DURATION_BOUNDS_MS.len() => format!("{}+", ms(DURATION_BOUNDS_MS[n - 1])),
        n => format!(
            "{}-{}",
            ms(DURATION_BOUNDS_MS[n - 1]),
            ms(DURATION_BOUNDS_MS[n])
        ),
    }
}

/// A bin's start: to the minute, or to the second when the bins are shorter than a minute.
fn bin_stamp(start: i64, bin_ms: i64) -> String {
    let minute = ui::utc_stamp(start);
    if bin_ms > 0 && bin_ms < 60_000 {
        format!("{minute}:{:02}", start.div_euclid(1000).rem_euclid(60))
    } else {
        minute
    }
}

/// How long a time bin is, as words: `250 ms`, `5 s`, `15 min`, `2 h`, `3 days`.
fn span_words(ms: i64) -> String {
    const UNITS: [(i64, &str, &str); 4] = [
        (86_400_000, "day", "days"),
        (3_600_000, "h", "h"),
        (60_000, "min", "min"),
        (1000, "s", "s"),
    ];
    for (size, one, many) in UNITS {
        if ms >= size {
            let n = (ms as f64 / size as f64).round() as i64;
            return format!("{n} {}", if n == 1 { one } else { many });
        }
    }
    format!("{ms} ms")
}

pub fn series(t: &Theme, s: &TrafficStats) -> Series {
    let c = &t.colors;
    let plain = chart::ink(t);
    let class_ink = [
        c.text_faint,
        c.success,
        c.text_muted,
        c.warning,
        c.danger,
        c.text_faint,
    ];
    let by_name = |rows: &[(String, u64)]| {
        rows.iter()
            .map(|(name, n)| Group::one(name.clone(), *n, plain))
            .collect()
    };
    Series {
        over_time: s
            .over_time
            .iter()
            .map(|&(start, n)| Group::one(bin_stamp(start, s.bin_ms), n, plain))
            .collect(),
        status_classes: s
            .status_classes
            .iter()
            .enumerate()
            .map(|(i, &n)| Group::one(CLASS_NAMES[i], n, class_ink[i]))
            .collect(),
        methods: by_name(&s.methods),
        hosts: by_name(&s.hosts),
        durations: s
            .durations
            .iter()
            .enumerate()
            .map(|(i, &n)| Group::one(duration_label(i), n, plain))
            .collect(),
        tools: s
            .tools
            .iter()
            .map(|&(tool, n)| Group::one(crate::panes::logger::tool_label(tool), n, plain))
            .collect(),
    }
}

/// A kit chart under `key`: its own parts stand under `<key>:`, so it reads as one component.
pub(super) fn kit(key: &str, chart: El<App>) -> El<App> {
    col().key(key).w_full().child(chart)
}

/// Columns of the kit, one per group in the group's own ink, the value over each.
fn columns(
    key: &str,
    label: &str,
    groups: &[Group],
    hover: Option<usize>,
    on_hover: impl Fn(&mut App, &mut weft::Act, Option<usize>) + 'static,
    cx: &Cx,
) -> El<App> {
    kit(
        key,
        BarChart::new(
            format!("{key}:chart"),
            label,
            groups.iter().map(|g| {
                let point = BarPoint::new(g.label.clone(), g.total() as f64);
                match g.parts.first() {
                    Some(p) => point.color(p.ink),
                    None => point,
                }
            }),
        )
        .height(CHART_H)
        .active(hover)
        .on_hover(on_hover)
        .framed(false)
        .build(cx),
    )
}

/// Named counts in the kit's breakdown: the name, the bar and the count. The card's title names
/// the column, so it has no headings of its own.
fn breakdown(cx: &Cx, key: &str, name: &str, groups: &[Group]) -> El<App> {
    let t = cx.theme();
    kit(
        key,
        BreakdownList::new(
            format!("{key}:chart"),
            name,
            groups
                .iter()
                .map(|g| BreakdownItem::new(g.label.clone(), g.total() as f64)),
        )
        .sort(false)
        .color(chart::ink(t))
        .framed(false)
        .build(cx),
    )
}

/// The charts in parts, two to a line when the pane is wide enough: the time line across the
/// pane, then `severity` beside the status classes and the rest.
pub fn view(
    app: &App,
    cx: &Cx,
    size: Size,
    sr: &Series,
    bin_ms: i64,
    severity: El<App>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let none = "No traffic yet. Browse through the proxy or send a request from Repeater.";
    let empty = |groups: &[Group]| groups.iter().all(|g| g.total() == 0);
    let time = if empty(&sr.over_time) {
        overview::nothing(cx, "dashboard-chart-time-plot", none)
    } else {
        col()
            .w_full()
            .gap(tk.gap)
            .child(chart::columns(
                cx,
                "dashboard-chart-time-plot",
                &sr.over_time,
                CHART_H,
                none,
            ))
            .children((bin_ms > 0).then(|| {
                role::caption(t, format!("Each column is {}.", span_words(bin_ms)))
                    .color(t.colors.text_muted)
            }))
    };
    let duration = if empty(&sr.durations) {
        overview::nothing(
            cx,
            "dashboard-chart-duration-plot",
            "No response times recorded yet.",
        )
    } else {
        // Rows, so that every bin keeps its name at any width.
        breakdown(
            cx,
            "dashboard-chart-duration-plot",
            "Response time (ms)",
            &sr.durations,
        )
    };
    let status = if empty(&sr.status_classes) {
        overview::nothing(cx, "dashboard-chart-status-bars", none)
    } else {
        columns(
            "dashboard-chart-status-bars",
            "Status classes",
            &sr.status_classes,
            app.dashboard.hover_status,
            |app, _, i| app.dashboard.hover_status = i,
            cx,
        )
        // The top grid line stands clear of the card's title.
        .pad_edges(weft::Edges {
            top: space::LG,
            ..weft::Edges::default()
        })
    };
    let list = |key: &str, name: &str, groups: &[Group]| {
        if empty(groups) {
            overview::nothing(cx, key, none)
        } else {
            breakdown(cx, key, name, groups)
        }
    };
    // A card of rows sits closer to its edge; words in place of the rows keep the card's inset.
    let list_card = |groups: &[Group]| {
        if empty(groups) {
            overview::card
        } else {
            overview::rows_card
        }
    };
    let cards = vec![
        overview::card(cx, "dashboard-chart-status", "Status classes", status),
        list_card(&sr.durations)(
            cx,
            "dashboard-chart-duration",
            "Response time (ms)",
            duration,
        ),
        severity,
        list_card(&sr.hosts)(
            cx,
            "dashboard-chart-hosts",
            "Top hosts",
            list("dashboard-chart-hosts-bars", "Host", &sr.hosts),
        ),
        list_card(&sr.methods)(
            cx,
            "dashboard-chart-methods",
            "Methods",
            list("dashboard-chart-methods-bars", "Method", &sr.methods),
        ),
        list_card(&sr.tools)(
            cx,
            "dashboard-chart-tools",
            "Traffic by tool",
            list("dashboard-chart-tools-bars", "Tool", &sr.tools),
        ),
    ];
    let per_line = if size == Size::Compact { 1 } else { 2 };
    let wide = vec![overview::card(
        cx,
        "dashboard-chart-time",
        "Requests over time",
        time,
    )];
    col()
        .w_full()
        .gap(if tk.parts == Parts::Lines {
            0.0
        } else {
            tk.gap
        })
        .child(chart::tiles(cx, "dashboard-chart-over-time", wide, 1))
        .children((tk.parts == Parts::Lines).then(|| ui::divider(t)))
        .child(chart::tiles(cx, "dashboard-charts", cards, per_line))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
    use domain::{TrafficRecord, TrafficTool, WorkspaceStore};

    use super::super::model::{compute_traffic_stats, traffic_stats_paged};
    use super::*;

    fn seed(
        store: &WorkspaceStore,
        at: i64,
        method: &str,
        host: &str,
        status: u16,
        ms: Option<u64>,
        tool: TrafficTool,
    ) {
        store
            .record_traffic_timed(
                &TrafficRecord {
                    timestamp_ms: at,
                    method: method.into(),
                    host: host.into(),
                    path: "/".into(),
                    status_code: status,
                    tool,
                    ..TrafficRecord::default()
                },
                "",
                "",
                ms,
            )
            .unwrap();
    }

    fn count(store: &WorkspaceStore, f: TrafficQueryFilter) -> u64 {
        store
            .query_traffic(
                &f,
                TrafficSort::default(),
                TrafficPage {
                    offset: 0,
                    limit: 0,
                },
            )
            .unwrap()
            .total
    }

    fn values(groups: &[Group]) -> Vec<(String, u64)> {
        groups
            .iter()
            .map(|g| (g.label.clone(), g.total()))
            .collect()
    }

    #[test]
    fn chart_series_equal_the_stores_counts() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        use TrafficTool::{Proxy, Repeater};
        seed(&store, 1_000, "GET", "a.test", 200, Some(10), Proxy);
        seed(&store, 2_000, "GET", "a.test", 404, Some(70), Proxy);
        seed(&store, 90_000, "POST", "b.test", 500, Some(300), Repeater);
        seed(&store, 90_500, "GET", "a.test", 200, Some(3_000), Proxy);
        seed(&store, 91_000, "DELETE", "c.test", 302, None, Repeater);
        seed(&store, 91_500, "GET", "b.test", 0, None, Proxy);

        let stats = compute_traffic_stats(&store).unwrap();
        let sr = series(&Theme::dark(), &stats);

        let total = count(&store, TrafficQueryFilter::default());
        assert_eq!(total, 6);
        assert_eq!(stats.total, total);
        assert_eq!(sr.over_time.iter().map(Group::total).sum::<u64>(), total);

        for (i, class) in sr.status_classes.iter().enumerate().take(5) {
            let n = count(
                &store,
                TrafficQueryFilter {
                    status_classes: vec![i as u8 + 1],
                    ..TrafficQueryFilter::default()
                },
            );
            assert_eq!(class.total(), n, "class {}", class.label);
        }
        assert_eq!(sr.status_classes[5].total(), 1);

        for g in &sr.methods {
            let n = count(
                &store,
                TrafficQueryFilter {
                    methods: vec![g.label.clone()],
                    ..TrafficQueryFilter::default()
                },
            );
            assert_eq!(g.total(), n, "method {}", g.label);
        }
        assert_eq!(values(&sr.methods)[0], ("GET".to_string(), 4));

        for g in &sr.hosts {
            let n = count(
                &store,
                TrafficQueryFilter {
                    hosts: Some(vec![g.label.clone()]),
                    ..TrafficQueryFilter::default()
                },
            );
            assert_eq!(g.total(), n, "host {}", g.label);
        }

        for g in &sr.tools {
            let tool = if g.label == "Proxy" { Proxy } else { Repeater };
            let n = count(
                &store,
                TrafficQueryFilter {
                    tools: vec![tool],
                    ..TrafficQueryFilter::default()
                },
            );
            assert_eq!(g.total(), n, "tool {}", g.label);
        }

        // 10 and 70 ms, 300 ms, 3 s; two exchanges have no recorded time.
        assert_eq!(
            sr.durations.iter().map(Group::total).collect::<Vec<_>>(),
            vec![1, 1, 0, 1, 0, 0, 1]
        );
    }

    #[test]
    fn an_empty_workspace_has_empty_series() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let stats = compute_traffic_stats(&store).unwrap();
        let sr = series(&Theme::dark(), &stats);
        assert!(sr.over_time.is_empty() && sr.methods.is_empty() && sr.hosts.is_empty());
        assert!(sr.status_classes.iter().all(|g| g.total() == 0));
        assert!(sr.durations.iter().all(|g| g.total() == 0));
    }

    #[test]
    fn traffic_at_one_instant_is_one_bin_and_a_spread_is_many() {
        let one = WorkspaceStore::open_in_memory().unwrap();
        for _ in 0..3 {
            seed(&one, 5_000, "GET", "a.test", 200, None, TrafficTool::Proxy);
        }
        let stats = compute_traffic_stats(&one).unwrap();
        assert_eq!(stats.over_time, vec![(5_000, 3)]);
        assert_eq!(stats.bin_ms, 0);

        let spread = WorkspaceStore::open_in_memory().unwrap();
        for at in [0, 10_000, 20_000, 240_000] {
            seed(&spread, at, "GET", "a.test", 200, None, TrafficTool::Proxy);
        }
        let stats = compute_traffic_stats(&spread).unwrap();
        assert_eq!(stats.over_time.len(), 24);
        assert!(stats.bin_ms > 0);
        assert_eq!(stats.over_time.iter().map(|b| b.1).sum::<u64>(), 4);
        assert_eq!(span_words(stats.bin_ms), "10 s");
    }

    #[test]
    fn response_time_bins_name_their_edges() {
        let labels: Vec<String> = (0..=DURATION_BOUNDS_MS.len()).map(duration_label).collect();
        assert_eq!(
            labels,
            [
                "<50", "50-100", "100-250", "250-500", "500-1k", "1k-2.5k", "2.5k+"
            ]
        );
    }

    #[test]
    fn a_write_during_the_scan_changes_neither_the_totals_nor_a_page() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        for i in 0..5 {
            seed(
                &store,
                1_000 + i,
                "GET",
                "a.test",
                200,
                None,
                TrafficTool::Proxy,
            );
        }
        let at_the_start = count(&store, TrafficQueryFilter::default());
        let mut writes = 0;
        let stats = traffic_stats_paged(&store, 2, || {
            seed(
                &store,
                9_000,
                "POST",
                "late.test",
                500,
                None,
                TrafficTool::Proxy,
            );
            writes += 1;
        })
        .unwrap();
        assert_eq!(writes, 3, "three pages of two, two and one");
        assert_eq!(stats.total, at_the_start);
        assert_eq!(stats.methods, vec![("GET".to_string(), 5)]);
        assert_eq!(
            count(&store, TrafficQueryFilter::default()),
            at_the_start + 3
        );
    }
}

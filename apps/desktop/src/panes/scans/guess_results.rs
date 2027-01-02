//! The Requests tab of a scan that guesses names: what was found, then what was hidden and what
//! the server answers for names that do not exist. The filter works on the answers that are in;
//! nothing is sent for it.

use std::rc::Rc;

use proxy::calibrate::{AnswerFilter, Learned, Shape};
use proxy::discovery::{DiscoveredPath, Hidden};
use proxy::param_miner::DiscoveredParam;
use weft::kit::{MenuOption, Tone};
use weft::{Act, Align, Cx, El, ScrollState, col, list, row};

use super::detail::{recorded, with_menu};
use super::guess_form::{FilterText, filter_fields};
use super::model::{ScanKind, ScanTaskDetail, format_param_location};
use crate::App;
use crate::panes::sitemap;
use ui::{self, Kind, Tokens, grid, text as role};

const LIST: &str = "scans-guessed-list";
const FILTER: &str = "scans-answers-filter";
/// Room for four of the filter's columns.
const FILTER_W: f32 = 480.0;

/// Whether a scan's Requests tab is this view.
pub fn shows(kind: ScanKind) -> bool {
    kind.guesses_names() || kind == ScanKind::ParamDiscovery
}

/// A line of the list; a place is an index in the task's detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line {
    Head,
    Path(usize),
    Param(usize),
    None,
    HiddenTitle(usize),
    Learned(usize),
    Nothing(usize),
    /// How many hidden answers the list does not hold.
    More(usize),
}

impl Line {
    fn key(self) -> String {
        match self {
            Line::Head => "scans-guessed-head".to_string(),
            Line::Path(at) => format!("scans-guessed-path-{at}"),
            Line::Param(at) => format!("scans-guessed-param-{at}"),
            Line::None => "scans-guessed-none".to_string(),
            Line::HiddenTitle(_) => "scans-guessed-hidden".to_string(),
            Line::Learned(at) => format!("scans-guessed-learned-{at}"),
            Line::Nothing(at) => format!("scans-guessed-nothing-{at}"),
            Line::More(_) => "scans-guessed-more".to_string(),
        }
    }
}

/// How many hidden answers are only in History.
fn unlisted(detail: &ScanTaskDetail) -> usize {
    // Names of parameters are only counted: many go in one request.
    let nothing = if detail.summary.kind.guesses_names() {
        detail.tally.nothing.saturating_sub(detail.nothing.len())
    } else {
        0
    };
    nothing + detail.unlisted
}

/// How many answers the filter hides, of those the list can show.
fn filtered(detail: &ScanTaskDetail) -> usize {
    let paths = detail.discovered.iter().filter(|p| p.hidden.is_some());
    paths.count() + detail.params.iter().filter(|p| p.hidden).count()
}

fn lines_of(detail: &ScanTaskDetail, show_hidden: bool) -> Vec<Line> {
    let paths = |hidden: bool| {
        let paths = detail.discovered.iter().enumerate();
        paths
            .filter(move |(_, path)| path.hidden.is_some() == hidden)
            .map(|(at, _)| Line::Path(at))
    };
    let params = |hidden: bool| {
        let params = detail.params.iter().enumerate();
        params
            .filter(move |(_, param)| param.hidden == hidden)
            .map(|(at, _)| Line::Param(at))
    };
    let mut lines = vec![Line::Head];
    lines.extend(paths(false).chain(params(false)));
    if lines.len() == 1 {
        lines.push(Line::None);
    }
    let hidden = detail.summary.hidden + filtered(detail) + detail.unlisted;
    if hidden == 0 {
        return lines;
    }
    lines.push(Line::HiddenTitle(hidden));
    lines.extend((0..detail.learned.len()).map(Line::Learned));
    if show_hidden {
        lines.extend(paths(true).chain(params(true)));
        lines.extend((0..detail.nothing.len()).map(Line::Nothing));
        let more = unlisted(detail);
        if more > 0 {
            lines.push(Line::More(more));
        }
    }
    lines
}

/// The counts, and the controls over what is listed.
fn bar(app: &App, cx: &Cx, detail: &ScanTaskDetail) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scans;
    let (filtered, running) = (filtered(detail), detail.summary.state.is_running());
    let mut words = cx.format(
        "scans.ending.guessed",
        &[
            ("found", &detail.summary.paths_found),
            ("hidden", &detail.summary.hidden),
        ],
    );
    let set = FilterText::of(detail.spec.filter()).count();
    let by_filter = if set > 0 {
        filtered + detail.unlisted
    } else {
        filtered
    };
    for (key, count) in [
        ("scans.filter.hides", by_filter),
        ("scans.guessed.unanswered", detail.tally.unanswered),
        ("scans.guessed.refused", detail.tally.refused),
        ("scans.guessed.unusable", detail.tally.unusable),
    ] {
        if count > 0 {
            words.push(' ');
            words.push_str(&cx.plural(key, count as f64, &[("count", &count)]));
        }
    }
    let label = match set {
        0 => cx.text("ui.filter").to_string(),
        n => format!("{} {n}", cx.text("ui.filter")),
    };
    let show = s.show_hidden;
    let panel_w = FILTER_W.min(cx.size().0 - 2.0 * tk.inset);
    let panel = s.answers_filter_open.then(|| {
        ui::popover_panel(
            "scans-answers-filter-panel",
            FILTER,
            cx.text("scans.filter.title"),
        )
        .width(panel_w)
        .child(filter_fields(
            cx,
            "scans-answers",
            panel_w - 2.0 * tk.inset,
            &s.answers_filter,
            |app| &mut app.scans.answers_filter,
        ))
        .on_reset(
            set > 0 || s.answers_filter.count() > 0,
            |app: &mut App, _| {
                app.scans.answers_filter = FilterText::default();
                apply(app, AnswerFilter::default());
            },
        )
        .primary(
            "scans-answers-apply",
            cx.text("scans.filter.apply"),
            |app: &mut App, _| match app.scans.answers_filter.parse() {
                Ok(filter) => apply(app, filter),
                Err(why) => app.toast(Tone::Danger, why),
            },
        )
        .on_close(|app: &mut App, _| app.scans.answers_filter_open = false)
        .build(cx)
    });
    row()
        .key("scans-guessed-bar")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, ui::space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::label(t, words.clone())
                .key("scans-guessed-counts")
                .color(t.colors.text_muted)
                .tooltip(words)
                .w(0.0)
                .grow(1.0),
        )
        .child(
            ui::button(
                cx,
                "scans-show-hidden",
                cx.text("scans.guessed.show_hidden"),
                Kind::Quiet,
            )
            .selected(show)
            .disabled(!show && detail.summary.hidden + filtered + detail.unlisted == 0)
            .on_press(move |app: &mut App, _| app.scans.show_hidden = !show)
            .build(cx),
        )
        .child(
            ui::button(cx, FILTER, &label, Kind::Quiet)
                .selected(set > 0)
                .disabled(running)
                .on_press(|app: &mut App, _| open_filter(app))
                .build(cx),
        )
        .children(panel)
}

fn open_filter(app: &mut App) {
    let s = &mut app.scans;
    if let Some(detail) = &s.detail {
        s.answers_filter = FilterText::of(detail.spec.filter());
        s.answers_filter_open = true;
    }
}

/// Filters the answers that are in and says how many are left.
fn apply(app: &mut App, filter: AnswerFilter) {
    let (Some(host), Some(id)) = (app.host.clone(), app.scans.selected_id) else {
        return;
    };
    app.scans.answers_filter_open = false;
    let work = host.filter_scan_answers(id, filter, None);
    app.spawn(work, move |app, _, result| match result {
        Ok(gone) => {
            super::refresh_tasks(app);
            let found = app.scans.tasks.iter().find(|task| task.id == id);
            let found = found.map_or(0, |task| task.paths_found);
            let mut words = app.plural("scans.filter.applied", found as f64, &[("count", &found)]);
            if gone > 0 {
                let left = app.plural("scans.filter.gone", gone as f64, &[("count", &gone)]);
                words = format!("{words}. {left}");
            }
            let tone = if gone > 0 {
                Tone::Warning
            } else {
                Tone::Success
            };
            app.toast(tone, words);
        }
        Err(why) => app.toast(Tone::Danger, why),
    });
}

pub fn view(app: &App, cx: &Cx, detail: &ScanTaskDetail, width: f32) -> El<App> {
    if detail.discovered.is_empty()
        && detail.params.is_empty()
        && detail.summary.hidden
            + detail.tally.refused
            + detail.tally.unanswered
            + detail.tally.unusable
            == 0
    {
        let running = detail.summary.state.is_running();
        return ui::empty_state(
            cx,
            "scans-disc-empty",
            cx.text(if running {
                "scans.guessed.none_yet"
            } else {
                "scans.guessed.none"
            }),
            running.then(|| cx.text("scans.no_requests_hint")),
            None,
        );
    }
    let row_h = grid::Ink::of(cx.theme()).row_h;
    let lines: Rc<[Line]> = lines_of(detail, app.scans.show_hidden).into();
    let keys = Rc::clone(&lines);
    let table = list(
        LIST,
        lines.len(),
        move |at| keys[at].key(),
        move |app: &App, cx: &Cx, at| match app.scans.detail.as_ref() {
            Some(detail) => line_view(cx, detail, lines[at], width),
            None => col(),
        },
    )
    .estimate(move |_| row_h)
    .sticky_header_rows(1, |_| 0)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .on_scroll_with(|_: &mut App, act: &mut Act, st: ScrollState| {
        if !ui::track(LIST, &st) {
            act.view_unchanged();
        }
    });
    col()
        .key("scans-guessed")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(bar(app, cx, detail))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(table)
                .children(ui::fades_over(cx, LIST, ui::Surface::Island, row_h)),
        )
}

fn line_view(cx: &Cx, detail: &ScanTaskDetail, line: Line, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let cols = [
        grid::Col::text(cx.text("ui.method"), 80.0).drops(2),
        grid::Col::fill("URL", 220.0),
        grid::Col::num(cx.text("ui.status"), 88.0),
        grid::Col::num(cx.text("scans.filter.length"), 80.0),
        grid::Col::num(cx.text("scans.filter.words"), 72.0).drops(3),
        grid::Col::num(cx.text("scans.filter.lines"), 72.0).drops(4),
        grid::Col::num(cx.text("scans.col.time"), 80.0).drops(5),
        grid::Col::fill(cx.text("scans.col.found_as"), 160.0).drops(1),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let answer = |method: &str, url: &str, shape: &Shape, note: String, id: i64, shown: bool| {
        let body = if shown { ink.body } else { ink.muted };
        let cells = [
            grid::mono(&ink, method, body),
            grid::mono(&ink, url, body),
            grid::figure(&ink, shape.status.to_string()),
            grid::figure(&ink, shape.length.to_string()),
            grid::figure(&ink, shape.words.to_string()),
            grid::figure(&ink, shape.lines.to_string()),
            grid::figure(&ink, format!("{} ms", shape.time_ms)),
            grid::words(&ink, note, ink.muted),
        ];
        let line = table.row(false, cells.into_iter().map(Some));
        with_menu(line, recorded(method, url, id))
    };
    let path = |path: &DiscoveredPath| {
        let url = match &path.host {
            Some(host) => host_url(&path.url, host),
            None => path.url.clone(),
        };
        let shown = path.hidden.is_none();
        let note = path_note(cx, path);
        answer(
            &path.method,
            &url,
            &path.shape,
            note,
            path.traffic_id,
            shown,
        )
    };
    match line {
        Line::Head => table.head(),
        Line::Path(at) => detail.discovered.get(at).map_or_else(col, |p| path(p)),
        Line::Nothing(at) => detail.nothing.get(at).map_or_else(col, |p| path(p)),
        Line::Param(at) => detail.params.get(at).map_or_else(col, |param| {
            let note = param_note(cx, param);
            let (method, url) = (&param.method, &param.url);
            answer(
                method,
                url,
                &param.shape,
                note,
                param.traffic_id,
                !param.hidden,
            )
        }),
        Line::None => grid::note(
            cx,
            cx.text(if detail.summary.state.is_running() {
                "scans.guessed.none_yet"
            } else {
                "scans.guessed.none"
            }),
        ),
        Line::HiddenTitle(count) => ui::section_header(
            cx,
            "scans-guessed-hidden-strip",
            &cx.format("scans.guessed.hidden", &[("count", &count)]),
            std::iter::empty::<El<App>>(),
        ),
        Line::Learned(at) => detail
            .learned
            .get(at)
            .map_or_else(col, |learned| grid::note(cx, learned_words(cx, learned))),
        Line::More(count) => grid::note(
            cx,
            cx.format("scans.guessed.in_history", &[("count", &count)]),
        ),
    }
}

/// The address `host` is asked for, as a browser sent there would show it.
fn host_url(url: &str, host: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|mut url| url.set_host(Some(host)).ok().map(|()| url.to_string()))
        .unwrap_or_else(|| host.to_string())
}

fn path_note(cx: &Cx, path: &DiscoveredPath) -> String {
    let kind = cx.text(if path.host.is_some() {
        "scans.disc.host"
    } else if path.is_directory {
        "scans.disc.directory"
    } else {
        "scans.disc.file"
    });
    let mut note = match path.hidden {
        None => kind.to_string(),
        Some(Hidden::Nothing) => cx.text("scans.disc.nothing").to_string(),
        Some(Hidden::Filter) => cx.text("scans.disc.filtered").to_string(),
    };
    if let Some(location) = &path.location {
        let key = if path.leaves_scope {
            "scans.disc.leaves_scope"
        } else {
            "scans.disc.redirects"
        };
        note = cx.format(key, &[("note", &note), ("location", location)]);
    }
    if path.unchecked.is_some() {
        note = cx.format("scans.disc.unchecked", &[("note", &note)]);
    }
    note
}

fn param_note(cx: &Cx, param: &DiscoveredParam) -> String {
    cx.format(
        "scans.disc.parameter",
        &[
            ("location", &format_param_location(param.location)),
            ("name", &param.name),
            ("reason", &param.reason),
        ],
    )
}

/// What a server answers for one kind of name that does not exist, and how many it hid.
fn learned_words(cx: &Cx, learned: &Learned) -> String {
    let length = if learned.varies {
        cx.text("scans.learned.varies").to_string()
    } else if learned.min_length == learned.max_length {
        cx.format("scans.learned.bytes", &[("length", &learned.min_length)])
    } else {
        cx.format(
            "scans.learned.between",
            &[("min", &learned.min_length), ("max", &learned.max_length)],
        )
    };
    let mut answer = vec![learned.status.to_string(), length];
    if learned.repeats {
        answer.push(cx.text("scans.learned.repeats").to_string());
    }
    if let Some(location) = &learned.location {
        answer.push(cx.format("scans.learned.redirects", &[("location", location)]));
    }
    let place = if learned.names.is_empty() {
        learned.place.clone()
    } else {
        format!("{} ({})", learned.place, learned.names)
    };
    cx.plural(
        "scans.learned",
        learned.hidden as f64,
        &[
            ("count", &learned.hidden),
            ("place", &place),
            ("answer", &answer.join(", ")),
        ],
    )
}

/// The exchanges of what was found and is not hidden.
pub(super) fn result_ids(detail: &ScanTaskDetail) -> Vec<i64> {
    let paths = detail.discovered.iter().filter(|p| p.hidden.is_none());
    let params = detail.params.iter().filter(|p| !p.hidden);
    paths
        .map(|p| p.traffic_id)
        .chain(params.map(|p| p.traffic_id))
        .collect()
}

/// What the message menu offers besides, over the answer recorded as `id`.
pub fn menu(app: &App, detail: &ScanTaskDetail, id: i64) -> Vec<MenuOption<App>> {
    let ids = result_ids(detail);
    vec![
        MenuOption::new(app.text("scans.guessed.in_map"))
            .on_press(move |app: &mut App, act| sitemap::reveal(app, act, id)),
        MenuOption::new(app.text("scans.guessed.audit"))
            .disabled(ids.is_empty())
            .on_press(move |app: &mut App, _| audit(app, &ids)),
    ]
}

/// The form of an audit that starts from the exchanges `ids`.
fn audit(app: &mut App, ids: &[i64]) {
    let w = &mut app.scans.wizard;
    w.kind = ScanKind::Audit;
    w.seeds_text.clear();
    w.traffic_ids_text = ids
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    super::open_wizard(app);
}

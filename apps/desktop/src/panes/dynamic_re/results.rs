//! Results: the output of a session, pasted or opened from a workspace file, as a table of
//! calls (time, process, call, arguments, result) with a filter, and the strings it contains.
//!
//! Reading and parsing run off the UI thread, bounded by `trace::MAX_BYTES` and `MAX_ROWS`; a
//! result that arrives after the input or the filter changed is dropped. The table is a
//! virtual grid over a held list of row numbers, so a frame builds the rows in sight only.

use std::rc::Rc;
use std::sync::Arc;

use policy::WorkspaceRoot;
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, KeyEvent, Role, ScrollState, col, list};

use super::trace::{self, Parsed};
use crate::App;
use crate::panes::Pane;
use crate::panes::notes::list_confined_workspace_files;
use ui::{self, Held, Size, grid, part};

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Source {
    Paste,
    File(String),
}

pub(super) enum Load {
    Empty,
    /// The workspace file being read, or `None` for the pasted text.
    Working(Option<String>),
    Ready(Arc<Parsed>),
    Failed(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Calls,
    Strings,
}

/// Row numbers of the parsed rows (or strings) a filter lets through, held until it changes.
type Shown = Rc<Held<Vec<u32>>>;

pub(super) struct State {
    input: String,
    last: Option<Source>,
    pub(super) files: Vec<String>,
    files_open: bool,
    load: Load,
    /// Moves with each read; a result of an earlier one is dropped.
    read_gen: u64,
    /// Moves with each filter; a result of an earlier one is dropped.
    filter_gen: u64,
    filter: String,
    mode: Mode,
    calls: Shown,
    strings: Shown,
    selected: Option<u32>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            input: String::new(),
            last: None,
            files: Vec::new(),
            files_open: false,
            load: Load::Empty,
            read_gen: 0,
            filter_gen: 0,
            filter: String::new(),
            mode: Mode::Calls,
            calls: Held::new(Vec::new()),
            strings: Held::new(Vec::new()),
            selected: None,
        }
    }
}

impl State {
    #[cfg(test)]
    pub(super) fn parsed(&self) -> Option<&Arc<Parsed>> {
        match &self.load {
            Load::Ready(p) => Some(p),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(super) fn shown_calls(&self) -> &[u32] {
        &self.calls
    }

    pub(super) fn is_working(&self) -> bool {
        matches!(self.load, Load::Working(_))
    }

    pub(super) fn set_input(&mut self, text: String) {
        self.input = text;
    }
}

fn shown_strings(strings: &[trace::RuntimeString], filter: &str) -> Vec<u32> {
    let needle = filter.trim().to_lowercase();
    strings
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            needle.is_empty()
                || s.value.to_lowercase().contains(&needle)
                || s.call.to_lowercase().contains(&needle)
        })
        .map(|(i, _)| i as u32)
        .collect()
}

struct Done {
    parsed: Arc<Parsed>,
    calls: Vec<u32>,
    strings: Vec<u32>,
}

/// Reads the workspace file `rel`: its first `MAX_BYTES` bytes (one more, so the parse knows
/// the file went on), as text.
fn read_file(workspace: &std::path::Path, rel: &str) -> Result<String, String> {
    let root = WorkspaceRoot::open(workspace).map_err(|e| e.to_string())?;
    let bytes = root
        .read_head(rel, trace::MAX_BYTES as u64 + 1)
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Parses the pasted text or a workspace file, off the UI thread.
pub(super) fn start(app: &mut App, source: Source) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let st = &mut app.dynamic_re.results;
    st.read_gen += 1;
    st.filter_gen += 1;
    st.selected = None;
    st.last = Some(source.clone());
    let (stamp, filter) = (st.read_gen, st.filter.clone());
    let pasted = match &source {
        Source::Paste => {
            st.load = Load::Working(None);
            Some(st.input.clone())
        }
        Source::File(rel) => {
            st.load = Load::Working(Some(rel.clone()));
            None
        }
    };
    let workspace = host.workspace_dir.clone();
    let typed = filter.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || -> Result<Done, String> {
                let text = match (pasted, source) {
                    (Some(text), _) => text,
                    (None, Source::File(rel)) => read_file(&workspace, &rel)?,
                    (None, Source::Paste) => String::new(),
                };
                let parsed = trace::parse(&text);
                let calls = trace::filtered(&parsed.rows, &filter);
                let strings = shown_strings(&parsed.strings, &filter);
                Ok(Done {
                    parsed: Arc::new(parsed),
                    calls,
                    strings,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            let st = &mut app.dynamic_re.results;
            if st.read_gen != stamp {
                return;
            }
            match res {
                Ok(done) => {
                    st.calls = Held::new(done.calls);
                    st.strings = Held::new(done.strings);
                    st.load = Load::Ready(done.parsed);
                    // The filter was typed while the text was read: apply it now.
                    if st.filter != typed {
                        refilter(app);
                    }
                }
                Err(why) => st.load = Load::Failed(why),
            }
        },
    );
}

/// The filter changed: the rows it lets through, worked out off the UI thread.
pub(super) fn set_filter(app: &mut App, value: String) {
    app.dynamic_re.results.filter = value;
    refilter(app);
}

fn refilter(app: &mut App) {
    let st = &mut app.dynamic_re.results;
    let Load::Ready(parsed) = &st.load else {
        return;
    };
    st.filter_gen += 1;
    let (read_gen, filter_gen) = (st.read_gen, st.filter_gen);
    let (parsed, filter) = (Arc::clone(parsed), st.filter.clone());
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                (
                    trace::filtered(&parsed.rows, &filter),
                    shown_strings(&parsed.strings, &filter),
                )
            })
            .await
            .map_err(|e| e.to_string())
        },
        move |app, _, res| {
            let st = &mut app.dynamic_re.results;
            if st.read_gen != read_gen || st.filter_gen != filter_gen {
                return;
            }
            if let Ok((calls, strings)) = res {
                st.calls = Held::new(calls);
                st.strings = Held::new(strings);
            }
        },
    );
}

/// The workspace's files, read again.
pub(super) fn list_files(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let workspace = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || list_confined_workspace_files(&workspace))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if let Ok(files) = res {
                app.dynamic_re.results.files = files.into_iter().map(|f| f.path).collect();
            }
        },
    );
}

fn retry(app: &mut App) {
    if let Some(source) = app.dynamic_re.results.last.clone() {
        start(app, source);
    }
}

pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.dynamic_re.results;
    let open = ui::select(
        "dynamic-re-results-file",
        cx.text("dynamic_re.results.open_file"),
    )
    .options(st.files.iter().cloned())
    .selected(None)
    .open(st.files_open)
    .on_open(|s: &mut App, open| {
        s.dynamic_re.results.files_open = open;
        if open {
            list_files(s);
        }
    })
    .on_choose(|s, i| {
        s.dynamic_re.results.files_open = false;
        if let Some(rel) = s.dynamic_re.results.files.get(i).cloned() {
            start(s, Source::File(rel));
        }
    })
    .max_w(220.0)
    .chrome()
    .build(cx);
    tools
        .control(open, 220.0)
        .search(
            "dynamic-re-results-filter",
            cx.text("dynamic_re.results.filter"),
            &st.filter,
            |s: &mut App, v| set_filter(s, v),
        )
        .primary(
            "dynamic-re-results-parse",
            cx.text("dynamic_re.results.parse"),
            Some(Builtin::Play),
            st.is_working(),
            |s, _| start(s, Source::Paste),
        )
}

fn call_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 5] {
    [
        grid::Col::text(cx.text("ui.time"), 96.0).drops(3),
        grid::Col::text(cx.text("dynamic_re.field.process"), 112.0).drops(2),
        grid::Col::text(cx.text("dynamic_re.results.call"), 140.0),
        grid::Col::fill(cx.text("dynamic_re.field.arguments"), 160.0),
        grid::Col::text(cx.text("dynamic_re.results.result"), 104.0).drops(1),
    ]
}

fn string_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 3] {
    [
        grid::Col::num(cx.text("dynamic_re.results.seen"), 64.0),
        grid::Col::fill(cx.text("dynamic_re.results.string"), 160.0),
        grid::Col::text(cx.text("dynamic_re.results.first_seen"), 140.0).drops(1),
    ]
}

/// A virtual grid: the head is the first (sticky) row, then `count` rows built as they come
/// into sight, `row_key(i)` naming row `i`.
#[allow(clippy::too_many_arguments)]
fn virtual_grid(
    cx: &Cx,
    key: &'static str,
    label: &str,
    count: usize,
    columns: usize,
    head: impl Fn(&Cx) -> El<App> + 'static,
    row: impl Fn(&App, &Cx, usize) -> El<App> + 'static,
    row_key: impl Fn(usize) -> String + 'static,
    on_nav: impl Fn(&mut App, usize) + 'static,
    at: Option<usize>,
) -> El<App> {
    let t = cx.theme();
    let row_h = grid::Ink::of(t).row_h;
    let scroll_key = key.to_string();
    let grid = list(
        key,
        count + 1,
        move |i| match i.checked_sub(1) {
            Some(r) => row_key(r),
            None => format!("{key}:head"),
        },
        move |s: &App, cx: &Cx, i| match i.checked_sub(1) {
            Some(r) => row(s, cx, r),
            None => head(cx),
        },
    )
    .role(Role::Grid)
    .label(label)
    .a11y_grid(count + 1, columns)
    .estimate(move |_| row_h)
    .sticky_header_rows(1, |_| 0)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .focusable()
    .focus_ring(t.colors.focus_ring)
    .on_key_with(move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
        if count == 0 || ev.mods.alt || ev.mods.shift {
            a.view_unchanged();
            return false;
        }
        let page = grid::page_rows(key, row_h, row_h);
        match grid::nav_target(ev, at, count, page) {
            Some(to) if at != Some(to) => {
                on_nav(s, to);
                a.scroll_to_row(key, to + 1, Align::Stretch);
                true
            }
            _ => {
                a.view_unchanged();
                false
            }
        }
    })
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        if !ui::track(&scroll_key, &st) {
            a.view_unchanged();
        }
    });
    col().w_full().h_full().child(grid).children(ui::fades_over(
        cx,
        key,
        ui::Surface::Island,
        row_h,
    ))
}

fn calls_grid(app: &App, cx: &Cx, parsed: &Arc<Parsed>, width: f32) -> El<App> {
    let st = &app.dynamic_re.results;
    let ink = grid::Ink::of(cx.theme());
    let shown = Rc::clone(&st.calls);
    let at = st
        .selected
        .and_then(|sel| shown.iter().position(|&r| r == sel));
    let (rows, keys, nav) = (Arc::clone(parsed), Rc::clone(&shown), Rc::clone(&shown));
    virtual_grid(
        cx,
        "dynamic-re-calls",
        cx.text("dynamic_re.results.calls"),
        shown.len(),
        5,
        move |cx: &Cx| grid::Table::new(&ink, &call_cols(cx)).fit(width).head(),
        move |s: &App, cx: &Cx, i| {
            let Some(&r) = shown.get(i) else {
                return col();
            };
            let row = &rows.rows[r as usize];
            let chosen = s.dynamic_re.results.selected == Some(r);
            grid::Table::new(&ink, &call_cols(cx))
                .fit(width)
                .row(
                    chosen,
                    vec![
                        Some(grid::mono(&ink, row.time.clone(), ink.muted)),
                        Some(grid::words(&ink, row.process.clone(), ink.body)),
                        Some(grid::mono(&ink, row.call.clone(), ink.body)),
                        Some(grid::mono(&ink, row.args.clone(), ink.body)),
                        Some(grid::mono(&ink, row.result.clone(), ink.body)),
                    ],
                )
                .key(format!("dynamic-re-call-{r}"))
                .on_press(move |s: &mut App| s.dynamic_re.results.selected = Some(r))
        },
        move |i| {
            keys.get(i)
                .map_or_else(String::new, |r| format!("dynamic-re-call-{r}"))
        },
        move |s, to| {
            if let Some(&r) = nav.get(to) {
                s.dynamic_re.results.selected = Some(r);
            }
        },
        at,
    )
}

fn strings_grid(app: &App, cx: &Cx, parsed: &Arc<Parsed>, width: f32) -> El<App> {
    let st = &app.dynamic_re.results;
    let ink = grid::Ink::of(cx.theme());
    let shown = Rc::clone(&st.strings);
    let (rows, keys) = (Arc::clone(parsed), Rc::clone(&shown));
    virtual_grid(
        cx,
        "dynamic-re-strings",
        cx.text("dynamic_re.results.strings"),
        shown.len(),
        3,
        move |cx: &Cx| grid::Table::new(&ink, &string_cols(cx)).fit(width).head(),
        move |_: &App, cx: &Cx, i| {
            let Some(&r) = shown.get(i) else {
                return col();
            };
            let s = &rows.strings[r as usize];
            grid::Table::new(&ink, &string_cols(cx))
                .fit(width)
                .row(
                    false,
                    vec![
                        Some(grid::figure(&ink, s.count.to_string())),
                        Some(grid::mono(&ink, s.value.clone(), ink.body)),
                        Some(grid::mono(&ink, s.call.clone(), ink.body)),
                    ],
                )
                .key(format!("dynamic-re-string-{r}"))
        },
        move |i| {
            keys.get(i)
                .map_or_else(String::new, |r| format!("dynamic-re-string-{r}"))
        },
        |_, _| {},
        None,
    )
}

fn rows_of(cx: &Cx, count: usize) -> String {
    cx.plural(
        "dynamic_re.results.rows",
        count as f64,
        &[("count", &count)],
    )
}

/// The formats found and what was left out.
fn summary(cx: &Cx, parsed: &Parsed) -> String {
    let mut words: Vec<String> = parsed
        .formats
        .iter()
        .map(|(f, n)| format!("{} {}", f.label(), rows_of(cx, *n)))
        .collect();
    if parsed.skipped > 0 {
        words.push(cx.plural(
            "dynamic_re.results.not_recognised",
            parsed.skipped as f64,
            &[("count", &parsed.skipped)],
        ));
    }
    if parsed.truncated {
        words.push(cx.format(
            "dynamic_re.results.cut_at",
            &[
                ("mb", &(trace::MAX_BYTES / (1024 * 1024))),
                ("rows", &trace::MAX_ROWS),
            ],
        ));
    }
    words.join(", ")
}

fn detail(app: &App, cx: &Cx, parsed: &Parsed) -> Option<El<App>> {
    let t = cx.theme();
    let st = &app.dynamic_re.results;
    // A row the filter hides has no detail.
    let at = st.selected.filter(|i| st.calls.contains(i))?;
    let row = parsed.rows.get(at as usize)?;
    let head = format!("{} {}", row.call, row.result).trim().to_string();
    Some(
        ui::strip(cx, "dynamic-re-call-detail")
            .child(ui::text::body_strong(t, head).min_w(0.0))
            .child(
                ui::text::data(t, row.args.clone())
                    .max_lines(6)
                    .w_full()
                    .min_w(0.0),
            ),
    )
}

pub(super) fn view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re.results;
    let size = app.pane_size(cx, Pane::DynamicRe);
    let input = part("dynamic-re-results-input")
        .title(cx.text("dynamic_re.results.pasted"))
        .well(
            ui::text_area(
                "dynamic-re-results-text",
                cx.text("dynamic_re.results.to_read"),
                st.input.clone(),
            )
            .placeholder(cx.text("dynamic_re.results.paste_hint"))
            .mono()
            .fill()
            .on_change(|s: &mut App, _, v| s.dynamic_re.results.set_input(v))
            .build(cx),
        )
        .build(t);
    let split = super::place(app, cx, "dynamic-re-results-split", span).list_detail(260.0, 320.0);
    let right_w = split.layout().second.0;
    let results = results_part(app, cx, size, right_w);
    split
        .build(cx, input, results, |s| {
            s.dynamic_re.splits.at("dynamic-re-results-split")
        })
        .grow(1.0)
        .h(0.0)
}

fn results_part(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re.results;
    let _ = size;
    let parsed = match &st.load {
        Load::Empty => {
            return part("dynamic-re-results")
                .title(cx.text("dynamic_re.results.calls"))
                .body([ui::empty_state(
                    cx,
                    "dynamic-re-results-empty",
                    cx.text("dynamic_re.results.empty_title"),
                    Some(cx.text("dynamic_re.results.empty_help")),
                    None,
                )])
                .build(t);
        }
        Load::Working(file) => {
            let words = match file {
                Some(rel) => cx.format("dynamic_re.results.reading_file", &[("file", rel)]),
                None => cx.text("dynamic_re.results.reading_paste").to_string(),
            };
            return part("dynamic-re-results")
                .title(cx.text("dynamic_re.results.calls"))
                .body([ui::loading_state(cx, "dynamic-re-results-loading", &words)])
                .build(t);
        }
        Load::Failed(why) => {
            return part("dynamic-re-results")
                .title(cx.text("dynamic_re.results.calls"))
                .body([ui::error_state(
                    cx,
                    "dynamic-re-results-error",
                    why,
                    |s: &mut App, _| retry(s),
                )])
                .build(t);
        }
        Load::Ready(p) => p,
    };
    let modes = [
        cx.text("dynamic_re.results.calls"),
        cx.text("dynamic_re.results.strings"),
    ];
    let selected = match st.mode {
        Mode::Calls => 0,
        Mode::Strings => 1,
    };
    let view = ui::segmented(
        "dynamic-re-results-mode",
        cx.text("dynamic_re.field.show"),
        modes,
    )
    .selected(Some(selected))
    .on_select(|s: &mut App, _, i| {
        s.dynamic_re.results.mode = if i == 0 { Mode::Calls } else { Mode::Strings };
    })
    .build(cx);
    let (shown, total) = match st.mode {
        Mode::Calls => (st.calls.len(), parsed.rows.len()),
        Mode::Strings => (st.strings.len(), parsed.strings.len()),
    };
    let count = if shown == total {
        rows_of(cx, total)
    } else {
        cx.format(
            "dynamic_re.results.shown",
            &[("shown", &shown), ("total", &total)],
        )
    };
    let status = parsed.truncated.then(|| {
        (
            cx.text("dynamic_re.results.cut_short").to_string(),
            Tone::Warning,
        )
    });
    let bar = ui::part::title_strip(
        t,
        "dynamic-re-results-strip",
        None,
        Some(&count),
        status,
        [view],
    );
    if parsed.rows.is_empty() {
        return part("dynamic-re-results")
            .bar(bar)
            .body([ui::empty_state(
                cx,
                "dynamic-re-results-none",
                cx.text("dynamic_re.results.none_title"),
                Some(&cx.plural(
                    "dynamic_re.results.none_help",
                    parsed.lines as f64,
                    &[("count", &parsed.lines)],
                )),
                None,
            )])
            .build(t);
    }
    if shown == 0 && !st.filter.is_empty() {
        let clear = ui::button(
            cx,
            "dynamic-re-results-clear",
            cx.text("dynamic_re.results.clear_filter"),
            ui::Kind::Quiet,
        )
        .on_press(|s: &mut App, _| set_filter(s, String::new()))
        .build(cx);
        return part("dynamic-re-results")
            .bar(bar)
            .body([ui::empty_state(
                cx,
                "dynamic-re-results-no-match",
                cx.text("dynamic_re.results.no_match"),
                Some(&cx.format(
                    "dynamic_re.results.nothing_matches",
                    &[("filter", &st.filter)],
                )),
                Some(clear),
            )])
            .build(t);
    }
    let table = match st.mode {
        Mode::Calls => calls_grid(app, cx, parsed, width),
        Mode::Strings => strings_grid(app, cx, parsed, width),
    };
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            ui::strip(cx, "dynamic-re-results-summary")
                .child(ui::text::caption(t, summary(cx, parsed)).key("dynamic-re-results-formats")),
        )
        .child(col().w_full().grow(1.0).h(0.0).child(table))
        .children(match st.mode {
            Mode::Calls => detail(app, cx, parsed),
            Mode::Strings => None,
        });
    part("dynamic-re-results").bar(bar).body([body]).build(t)
}

//! Results: a toolbar, then the matrix as one part (a row per recorded request, a column per
//! identity, the owner's own response first) and, under a chosen cell, the shared message pair
//! with what the cell means in plain words. Nothing shows in the pair until a cell is chosen.

use domain::TrafficRecord;
use proxy::authz::SENT_WITHOUT;
use weft::kit::{ContextMenu, MenuOption, ProgressBar, Tone};
use weft::{Align, Builtin, Cx, El, col, el, row};

use super::{
    AuthzRunState, AuthzSort, MatrixRow, MatrixVerdict, OpenMenu, SubTab, VerdictCounts,
    VerdictFilter, build_matrix_rows, clear_results, count_verdicts, filter_and_sort_rows,
    format_bytes, hide_detail, identity_color, recorded, select_row, set_source, start_batch_check,
    toggle_live, with_menu,
};
use crate::App;
use crate::host::Detail;
use crate::panes::Pane;
use crate::panes::editor::pair::{Half, Pair, Status, Which};
use crate::panes::filter_form::{Form, chip, chip_w, chips, line};
use crate::panes::message::{self, MenuKind};
use ui::theme;
use ui::{self, FadeScroll, Item, Kind, Tokens, grid, space};

/// The width of the filter panel.
const FILTER_W: f32 = 380.0;

/// One request of the matrix: what the owner got, and the cell of each identity column.
struct Line {
    method: String,
    url: String,
    original_id: Option<i64>,
    original_status: u16,
    original_length: usize,
    cells: Vec<Option<MatrixRow>>,
    /// A replay that produced nothing for this request: it has no identity to sit under.
    failed: Option<MatrixRow>,
}

/// The identities that have a cell, in the order they are set up (then the vault roles, then
/// Unauthenticated, then any older ones), and the lines of `rows` (already filtered and
/// sorted) in the order of their first row.
fn lay_out(app: &App, all: &[MatrixRow], rows: &[MatrixRow]) -> (Vec<String>, Vec<Line>) {
    let saved = &app.authz.saved;
    let mut known: Vec<&str> = saved
        .config
        .identities
        .iter()
        .map(|i| i.name.as_str())
        .chain(saved.vault_roles.iter().map(String::as_str))
        .chain(["Unauthenticated"])
        .collect();
    // A cell is a replay, or an identity that was not sent; a row that failed is neither.
    let is_cell =
        |r: &MatrixRow| r.replay_traffic_id.is_some() || r.verdict != MatrixVerdict::Error;
    for r in all {
        if is_cell(r) && !known.contains(&r.identity.as_str()) {
            known.push(&r.identity);
        }
    }
    // With no replay at all (a run that reached nothing), the identities set up still head
    // the columns, so a failed request has a place in the matrix.
    let any_replay = all.iter().any(is_cell);
    let columns: Vec<String> = if any_replay {
        known
            .into_iter()
            .filter(|name| all.iter().any(|r| is_cell(r) && r.identity == *name))
            .map(str::to_string)
            .collect()
    } else {
        saved
            .config
            .identities
            .iter()
            .map(|i| i.name.clone())
            .collect()
    };

    let mut lines: Vec<(String, Line)> = Vec::new();
    for r in rows {
        let key = match r.original_traffic_id {
            Some(id) => format!("o{id}"),
            None => format!("u{}:{}", r.checked_at_ms, r.url),
        };
        let at = match lines.iter().position(|(k, _)| *k == key) {
            Some(at) => at,
            None => {
                lines.push((
                    key,
                    Line {
                        method: r.method.clone(),
                        url: r.url.clone(),
                        original_id: r.original_traffic_id,
                        original_status: r.original_status,
                        original_length: r.original_length,
                        cells: vec![None; columns.len()],
                        failed: None,
                    },
                ));
                lines.len() - 1
            }
        };
        let line = &mut lines[at].1;
        match columns.iter().position(|c| *c == r.identity) {
            Some(col) => line.cells[col] = Some(r.clone()),
            None if r.replay_traffic_id.is_none() => line.failed = Some(r.clone()),
            None => {}
        }
    }
    (columns, lines.into_iter().map(|(_, l)| l).collect())
}

/// What a cell means, in plain words, followed by the parameters its replay was sent without.
pub(super) fn explain(row: &MatrixRow) -> String {
    let detail = row.error_detail.as_deref().unwrap_or_default();
    // The bypass words quote the whole note already.
    let Some(at) = detail
        .find(SENT_WITHOUT)
        .filter(|_| row.verdict != MatrixVerdict::Bypass)
    else {
        return explain_verdict(row);
    };
    let mut plain = row.clone();
    plain.error_detail =
        Some(detail[..at].trim_end_matches("; ").to_string()).filter(|d| !d.is_empty());
    format!("{} Note: {}.", explain_verdict(&plain), &detail[at..])
}

fn explain_verdict(row: &MatrixRow) -> String {
    let alike = (row.similarity * 100.0).round() as u32;
    match row.verdict {
        MatrixVerdict::Bypass => {
            let same = format!(
                "The same response as the owner's: status {} and {alike}% alike. Likely broken access control.",
                row.replay_status
            );
            match &row.error_detail {
                Some(note) => format!("{same} Before you report it: {note}."),
                None => same,
            }
        }
        MatrixVerdict::Enforced => match row.replay_status {
            401 | 403 => format!("Refused with {}. Access control held.", row.replay_status),
            // The run keeps the verdict, not what decided it: a redirect and a refusal marker
            // in the response both end here, so the words name both.
            300..=399 => format!(
                "Status {}: a redirect away from the owner's response, or a response with a refusal marker. Access control held.",
                row.replay_status
            ),
            _ => "The response carries a refusal marker. Access control held.".to_string(),
        },
        MatrixVerdict::Inconclusive => match (&row.error_detail, row.replay_traffic_id) {
            (Some(why), None) => format!("Not checked: {why}. Check it by hand."),
            (Some(why), Some(_)) => {
                format!("Status {}: {why}. Check it by hand.", row.replay_status)
            }
            (None, _) => format!(
                "Not the owner's response ({alike}% alike) and not a refusal: status {}. Check it by hand.",
                row.replay_status
            ),
        },
        MatrixVerdict::Expired => format!(
            "Not checked: {}. Store a new credential for this identity, or press Run to try it again.",
            row.error_detail
                .as_deref()
                .unwrap_or("its credential is no longer good")
        ),
        MatrixVerdict::Error => {
            let said = row
                .error_detail
                .clone()
                .unwrap_or_else(|| "The replay got no usable reply.".to_string());
            if row.replay_traffic_id.is_some() {
                said
            } else {
                format!("{said} Check the scope and the network policy, then run again.")
            }
        }
    }
}

fn verdict_tone(v: MatrixVerdict) -> Tone {
    match v {
        MatrixVerdict::Bypass | MatrixVerdict::Error => Tone::Danger,
        MatrixVerdict::Enforced => Tone::Success,
        MatrixVerdict::Inconclusive | MatrixVerdict::Expired => Tone::Warning,
    }
}

fn toolbar(app: &App, cx: &Cx, width: f32, counts: VerdictCounts, shown: usize) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.authz;
    let has_results = !s.results.is_empty() || !s.session_errors.is_empty();
    let count = if shown == counts.all {
        ui::count_label(shown, "check", "checks")
    } else {
        format!("{shown} of {}", counts.all)
    };
    let count_w = ui::text_w(tk.text.label.size, &count) + space::XS;
    let search_w =
        (width - 2.0 * tk.inset - count_w - 2.0 * tk.control_h - 3.0 * tk.gap).clamp(160.0, 320.0);
    let search = ui::field(cx, "authz-search", "Search results", &s.filter_text)
        .placeholder("Search method, URL or identity…")
        .on_change(|app: &mut App, _, v: String| app.authz.filter_text = v)
        .build(cx)
        .w(search_w);

    let panel = s.filter_open.then(|| {
        let form = Form::of(cx, FILTER_W);
        let item = |key: &str, label: String, target: VerdictFilter| {
            let w = chip_w(cx, &label, false);
            (
                chip(
                    cx,
                    key.to_string(),
                    &label,
                    None,
                    s.verdict_filter == target,
                    move |app| app.authz.verdict_filter = target,
                ),
                w,
            )
        };
        let results = chips(
            cx,
            form,
            vec![
                item(
                    "authz-filter-all",
                    format!("All {}", counts.all),
                    VerdictFilter::All,
                ),
                item(
                    "authz-filter-bypass",
                    format!("Bypassed {}", counts.bypass),
                    VerdictFilter::Bypass,
                ),
                item(
                    "authz-filter-enforced",
                    format!("Enforced {}", counts.enforced),
                    VerdictFilter::Enforced,
                ),
                item(
                    "authz-filter-inconclusive",
                    format!("Unknown {}", counts.inconclusive),
                    VerdictFilter::Inconclusive,
                ),
                item(
                    "authz-filter-expired",
                    format!("Expired {}", counts.expired),
                    VerdictFilter::Expired,
                ),
                item(
                    "authz-filter-error",
                    format!("Error {}", counts.error),
                    VerdictFilter::Error,
                ),
            ],
        );
        let sort_idx = match s.sort {
            AuthzSort::Newest => 0,
            AuthzSort::Verdict => 1,
            AuthzSort::Host => 2,
        };
        let sort = ui::select("authz-sort", "Sort by")
            .options(["Newest", "Most serious", "Host"])
            .selected(Some(sort_idx))
            .open(s.open_menu == Some(OpenMenu::Sort))
            .on_open(|app: &mut App, open| {
                app.authz.open_menu = open.then_some(OpenMenu::Sort);
            })
            .on_choose(|app, idx| {
                app.authz.sort = match idx {
                    1 => AuthzSort::Verdict,
                    2 => AuthzSort::Host,
                    _ => AuthzSort::Newest,
                };
            })
            .build(cx);
        ui::popover_panel("authz-filter-panel", "authz-filter", "Filter")
            .width(FILTER_W)
            .child(line(cx, form, "authz-filters", "Result", results))
            .child(line(
                cx,
                form,
                "authz-sort-line",
                "Sort by",
                row().w_full().child(sort),
            ))
            .on_reset(
                s.verdict_filter != VerdictFilter::All || s.sort != AuthzSort::Newest,
                |app: &mut App, _| {
                    app.authz.verdict_filter = VerdictFilter::All;
                    app.authz.sort = AuthzSort::Newest;
                },
            )
            .on_close(|app: &mut App, _| {
                app.authz.filter_open = false;
                app.authz.open_menu = None;
            })
            .build(cx)
    });

    let live = s.saved.live;
    ui::toolbar("authz-toolbar", width)
        .start(Item::new(search, search_w))
        .end(Item::new(
            ui::text::label(t, count).color(t.colors.text_muted),
            count_w,
        ))
        .filter(
            cx,
            "authz-filter",
            usize::from(s.verdict_filter != VerdictFilter::All),
            |app: &mut App, open| app.authz.filter_open = open,
            panel,
        )
        .more(
            MenuOption::new("Check new requests live")
                .checked(live)
                .on_press(move |app: &mut App, _| toggle_live(app, !live)),
        )
        .more(
            MenuOption::new("Clear results")
                .icon(Builtin::Trash)
                .disabled(!has_results)
                .on_press(|app: &mut App, _| clear_results(app)),
        )
        .build(app, cx)
}

/// The run's progress, one line under the toolbar while there is a run to show.
fn progress(app: &App, cx: &Cx) -> Option<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let run = app.authz.latest_run.as_ref()?;
    let frac = if run.total == 0 {
        0.0_f64
    } else {
        run.tested as f64 / run.total as f64
    };
    let (state, tone) = match run.state {
        AuthzRunState::Running => ("checking", Tone::Neutral),
        AuthzRunState::Finished if run.tested < run.total => ("finished", Tone::Warning),
        AuthzRunState::Finished => ("finished", Tone::Success),
        AuthzRunState::Stopped => ("stopped", Tone::Warning),
    };
    // With nothing replayed a tinted track reads as a full bar.
    let bar_tone = if run.tested == 0 { Tone::Neutral } else { tone };
    let words = format!(
        "Run {} {state}: {} of {} replayed",
        run.id, run.tested, run.total
    );
    Some(
        row()
            .key("authz-run-progress-bar")
            .w_full()
            .shrink(0.0)
            .h(tk.control_h)
            .pad_xy(tk.inset, 0.0)
            .gap(tk.block)
            .align(Align::Center)
            .child(
                ProgressBar::new("authz-progress", "Run progress")
                    .value(Some(frac))
                    .value_text(format!("{}%", (frac * 100.0).round() as u32))
                    .tone(bar_tone)
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
            )
            .child(
                ui::text::label(t, words)
                    .color(t.colors.text_muted)
                    .shrink(0.0),
            ),
    )
}

/// The Results tab.
pub(super) fn tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let s = &app.authz;
    let all_rows = build_matrix_rows(&s.results, &s.session_errors);
    let counts = count_verdicts(&all_rows);
    let visible = filter_and_sort_rows(&all_rows, s.verdict_filter, &s.filter_text, s.sort);
    let chosen = s
        .selected_row_key
        .as_deref()
        .and_then(|key| visible.iter().find(|r| r.row_key == key));

    let mut out = col()
        .key("authz-matrix-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar(app, cx, width, counts, visible.len()))
        .children(progress(app, cx));

    if !s.loaded && s.results.is_empty() {
        return out.child(ui::loading_state(
            cx,
            "authz-matrix-loading",
            "Loading results…",
        ));
    }
    if visible.is_empty() {
        let empty = if all_rows.is_empty() {
            let act = if s.configured() {
                ui::button(cx, "authz-empty-run", "Run", Kind::Primary)
                    .icon(Builtin::Play)
                    .on_press(|app: &mut App, _| start_batch_check(app))
                    .build(cx)
            } else {
                ui::button(cx, "authz-go-settings", "Add an identity", Kind::Primary)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| app.authz.tab = SubTab::Identities)
                    .build(cx)
            };
            ui::empty_state(
                cx,
                "authz-matrix-empty",
                "No checks yet",
                Some(
                    "Each check replays a recorded request as another identity and says whether access was enforced or bypassed.",
                ),
                Some(act),
            )
        } else {
            ui::empty_state(
                cx,
                "authz-matrix-empty",
                "No matching results",
                Some("Clear the search or set the result filter to All."),
                None,
            )
        };
        return out.child(empty);
    }

    let (columns, lines) = lay_out(app, &all_rows, &visible);
    let part_h = app.below_toolbar(cx, Pane::Authz) - progress_h(app, cx);
    let table_part = results_part(app, cx, width, &columns, &lines, chosen);
    let body = match chosen.filter(|r| r.replay_traffic_id.is_some() || s.show_owner) {
        Some(row) => {
            let split = ui::split(
                "authz-split",
                "Resize the results and the chosen cell",
                &s.split_matrix,
                (width, part_h),
            )
            .over(0.45);
            split
                .build(cx, table_part, detail(app, cx, row, width), |app| {
                    &mut app.authz.split_matrix
                })
                .w_full()
                .grow(1.0)
                .h(0.0)
        }
        None => table_part.w_full().grow(1.0).h(0.0),
    };
    let items = s
        .menu_msg
        .as_ref()
        .map(|m| message::menu(app, cx, m, MenuKind::default()))
        .unwrap_or_default();
    out = out.child(
        ContextMenu::new("authz-message-menu", body)
            .items(items)
            .bind(&s.menu, |app: &mut App| &mut app.authz.menu)
            .build(cx),
    );
    out
}

/// The height the run's progress line takes under the toolbar.
fn progress_h(app: &App, cx: &Cx) -> f32 {
    if app.authz.latest_run.is_some() {
        Tokens::of(cx.theme()).control_h
    } else {
        0.0
    }
}

/// The matrix part: the head and a row per request, the chosen cell's words under it.
fn results_part(
    app: &App,
    cx: &Cx,
    width: f32,
    columns: &[String],
    lines: &[Line],
    chosen: Option<&MatrixRow>,
) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);

    // The request (method, URL, owner) stays; the identity columns scroll sideways beside it,
    // so every identity stays reachable however many there are.
    let request_cols = [
        grid::Col::text("Method", 80.0).drops(2),
        grid::Col::fill("URL", 160.0),
        grid::Col::text("Owner", 120.0).drops(1),
    ];
    let identity_cols: Vec<grid::Col> = columns
        .iter()
        .map(|name| {
            // Wide enough for the identity's name, up to a point.
            let words = ui::text_w(Tokens::of(cx.theme()).text.body.size, name);
            grid::Col::text(name, (words + 64.0).clamp(140.0, 260.0))
        })
        .collect();
    let identities = grid::Table::new(&ink, &identity_cols);
    // The request takes what the identity columns leave while they all fit beside at least a
    // readable URL; with more, the request keeps 40% and the identities scroll.
    let room = width - identities.min_w();
    let left_w = if room >= 360.0 {
        room
    } else {
        (width * 0.4).clamp(220.0, 460.0)
    };
    let request = grid::Table::new(&ink, &request_cols).fit(left_w);

    let mut left_rows = Vec::new();
    let mut right_rows = Vec::new();
    for (li, line) in lines.iter().enumerate() {
        let owner = grid::data(
            &ink,
            format!(
                "{} {}",
                line.original_status,
                format_bytes(line.original_length)
            ),
            theme::status_color(t, Some(line.original_status)),
        );
        let mut r = request
            .row(
                false,
                [
                    Some(grid::data(&ink, line.method.clone(), ink.body)),
                    Some(grid::mono(&ink, line.url.clone(), ink.body)),
                    Some(owner),
                ],
            )
            .key(format!("authz-matrix-row-{li}"));
        if let Some(id) = line.original_id {
            r = with_menu(r, recorded(id, &line.method, &line.url));
        }
        left_rows.push(r);

        let mut cells: Vec<Option<El<App>>> = line
            .cells
            .iter()
            .enumerate()
            .map(|(ci, cell)| {
                cell.as_ref().map(|r| {
                    cell_of(
                        app,
                        cx,
                        &ink,
                        r,
                        &columns[ci],
                        format!("authz-cell-{li}-{ci}"),
                        chosen.is_some_and(|c| c.row_key == r.row_key),
                    )
                })
            })
            .collect();
        if let (Some(failed), Some(first)) = (&line.failed, cells.first_mut())
            && first.is_none()
        {
            // A replay that produced nothing sits in the first identity column.
            *first = Some(cell_of(
                app,
                cx,
                &ink,
                failed,
                "",
                format!("authz-cell-{li}-failed"),
                chosen.is_some_and(|c| c.row_key == failed.row_key),
            ));
        }
        right_rows.push(
            identities
                .row(false, cells)
                .key(format!("authz-matrix-cells-{li}")),
        );
    }

    // The header stays while the rows scroll up and down. The identity names follow the
    // columns sideways: they are drawn from the body's own horizontal offset.
    let x = cx
        .horizontal_viewport("authz-matrix-cols")
        .map_or(0.0, |(x, _)| x);
    let head = row()
        .w_full()
        .shrink(0.0)
        .child(
            col()
                .key("authz-matrix-head")
                .w(left_w)
                .shrink(0.0)
                .child(request.strip(t, "authz-matrix-request-strip")),
        )
        .children((!identity_cols.is_empty()).then(|| {
            let names = grid::strip_row(
                t,
                "authz-matrix-names-strip",
                identities.min_w(),
                columns.iter().enumerate().map(|(ci, name)| {
                    grid::header_cell(&ink, ci, 140.0, name, false).key(format!("authz-head-{ci}"))
                }),
            )
            .translate(-x, 0.0);
            col().w(0.0).grow(1.0).clip().child(names)
        }));

    let mut sides = vec![col().w(left_w).shrink(0.0).children(left_rows)];
    if !identity_cols.is_empty() {
        sides.push(
            col()
                .w(0.0)
                .grow(1.0)
                .fade_scroll_x(cx, "authz-matrix-cols", ui::Surface::Island)
                .child(
                    col()
                        .w_full()
                        .min_w(identities.min_w())
                        .children(right_rows),
                ),
        );
    }
    let list = col()
        .key("authz-matrix-table")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "authz-matrix-rows", ui::Surface::Island)
                .child(row().w_full().align(Align::Start).children(sides)),
        );
    let mut body = vec![list];
    if let Some(row) = chosen {
        body.push(chosen_strip(app, cx, row));
    }
    ui::part("authz-matrix").bar(head).body(body).build(t)
}

/// A cell: the identity's colour, the status it got and what that means, pressable.
fn cell_of(
    app: &App,
    cx: &Cx,
    ink: &grid::Ink,
    r: &MatrixRow,
    identity: &str,
    key: String,
    chosen: bool,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let colour = identity_color(t, &app.authz.saved, identity);
    let words = if r.replay_status == 0 {
        r.verdict.label().to_string()
    } else {
        format!("{} {}", r.replay_status, r.verdict.label())
    };
    let row_item = r.clone();
    let words_key = format!("{key}-words");
    let mut cell = row()
        .key(key)
        .w_full()
        .h(ink.row_h - 2.0 * space::XXS)
        .pad_xy(space::XS, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .radius(tk.radius.tag)
        .cursor(weft::Cursor::Pointer)
        .hover_fill(ink.hover)
        .on_press(move |app: &mut App| select_row(app, &row_item));
    if chosen {
        cell = cell.fill(ink.selection).hover_fill(ink.selection);
    }
    if !identity.is_empty() {
        cell = cell.child(el().size(8.0, 8.0).radius(4.0).fill(colour).shrink(0.0));
    }
    cell.child(grid::words(ink, words, r.verdict.color(t)).key(words_key))
}

/// The chosen cell's words under the matrix: who, what it is, what it means, and which of the
/// two exchanges the pair shows.
fn chosen_strip(app: &App, cx: &Cx, row: &MatrixRow) -> El<App> {
    let t = cx.theme();
    let s = &app.authz;
    let lead = vec![
        ui::tag(cx, row.verdict.label(), verdict_tone(row.verdict)),
        ui::text::body_strong(t, row.identity.clone()).shrink(0.0),
        ui::text::data_muted(t, format!("{} {}", row.method, row.url))
            .max_lines(1)
            .min_w(0.0)
            .shrink(1.0)
            .tooltip(format!("{} {}", row.method, row.url)),
    ];
    let mut actions = Vec::new();
    if row.replay_traffic_id.is_some() && row.original_traffic_id.is_some() {
        actions.push(
            ui::segmented("authz-pair-source", "Show", ["Replay", "Original"])
                .selected(Some(usize::from(s.show_owner)))
                .on_select(|app: &mut App, _, i| set_source(app, i == 1))
                .build(cx),
        );
    }
    if row.replay_traffic_id.is_none() && row.original_traffic_id.is_some() && !s.show_owner {
        actions.push(
            ui::button(cx, "authz-show-original", "Show the original", Kind::Quiet)
                .on_press(|app: &mut App, _| set_source(app, true))
                .build(cx),
        );
    }
    ui::strip(cx, "authz-chosen")
        .child(ui::strip_head(cx, lead, actions))
        .child(ui::text::body(t, explain(row)).color(t.colors.text_muted))
}

/// The status line of one half of the chosen exchange.
fn status(d: &Detail, which: Which) -> Status {
    let r: &TrafficRecord = &d.record;
    let mut facts = vec![r.http_version.clone()];
    match which {
        Which::Request => {
            facts.insert(0, r.host.clone());
            if !d.request_body.is_empty() {
                facts.push(format_bytes(d.request_body.len()));
            }
        }
        Which::Response => {}
    }
    facts.retain(|f| !f.is_empty());
    Status {
        code: (which == Which::Response).then_some(r.status_code),
        facts,
        note: None,
    }
}

/// The shared pair of the chosen cell: the request as the identity sent it and the response it
/// got, or the owner's own exchange. Hide closes it and chooses nothing.
fn detail(app: &App, cx: &Cx, row: &MatrixRow, width: f32) -> El<App> {
    let s = &app.authz;
    let id = if s.show_owner {
        row.original_traffic_id
    } else {
        row.replay_traffic_id
    };
    let shown = s.detail.as_ref().filter(|(i, _)| Some(*i) == id);
    let missing = match (id, &s.detail_error) {
        (None, _) if s.show_owner => Some("The original exchange is not in History.".to_string()),
        (None, _) => Some(
            row.error_detail
                .clone()
                .unwrap_or_else(|| "No replayed exchange was recorded.".to_string()),
        ),
        (Some(_), Some(e)) => Some(format!(
            "The exchange could not be read: {e}. Choose the cell again to retry."
        )),
        (Some(_), None) => None,
    };
    let half = |which: Which| {
        let reading = match which {
            Which::Request => "Reading the request…",
            Which::Response => "Reading the response…",
        };
        let words = match (&missing, shown) {
            (Some(m), _) => m.as_str(),
            (None, Some(_)) if which == Which::Response => "This exchange has no response.",
            _ => reading,
        };
        match shown {
            Some((_, d)) => {
                Half::read(&d.view, which, s.detail_rev, words).status(status(&d.detail, which))
            }
            None => Half::empty(words),
        }
    };
    Pair::new("authz", &s.pair, |s| &mut s.authz.pair)
        .width(width)
        .hide(|app, _| hide_detail(app))
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(cx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(verdict: MatrixVerdict, status: u16, similarity: f64) -> MatrixRow {
        MatrixRow {
            row_key: "k".to_string(),
            method: "GET".to_string(),
            url: "http://x/".to_string(),
            original_traffic_id: Some(1),
            original_status: 200,
            original_length: 10,
            identity: "Bob".to_string(),
            replay_traffic_id: Some(2),
            replay_status: status,
            replay_length: 10,
            similarity,
            verdict,
            checked_at_ms: 0,
            error_detail: None,
        }
    }

    #[test]
    fn a_verdict_is_explained_in_plain_words_with_the_numbers_it_has() {
        let bypass = explain(&row(MatrixVerdict::Bypass, 200, 0.97));
        assert!(bypass.contains("97% alike") && bypass.contains("broken access control"));
        let mut with_note = row(MatrixVerdict::Bypass, 200, 0.97);
        with_note.error_detail = Some("it was also sent x-key (1)".to_string());
        assert!(explain(&with_note).contains("it was also sent x-key (1)"));
        assert!(explain(&row(MatrixVerdict::Enforced, 403, 0.0)).contains("Refused with 403"));
        let mut refused = row(MatrixVerdict::Enforced, 403, 0.0);
        refused.error_detail = Some("it was sent without sid (1)".to_string());
        let refused = explain(&refused);
        assert!(refused.contains("Refused with 403") && refused.contains("without sid"));
        // What was removed is said after the ordinary words, not instead of them.
        let mut unsure = row(MatrixVerdict::Inconclusive, 200, 0.4);
        unsure.error_detail = Some("it was sent without sid (1)".to_string());
        let unsure = explain(&unsure);
        assert!(unsure.contains("40% alike") && unsure.contains("without sid"));
        let mut broken = row(MatrixVerdict::Error, 500, 0.0);
        broken.error_detail =
            Some("Replay returned status 500; it was sent without sid (1)".into());
        let broken = explain(&broken);
        assert!(broken.contains("status 500") && broken.contains("without sid"));
        // A 3xx may be a redirect or a response with a refusal marker; the words claim neither alone.
        let redirected = explain(&row(MatrixVerdict::Enforced, 302, 0.0));
        assert!(redirected.contains("a redirect") && redirected.contains("refusal marker"));
        assert!(explain(&row(MatrixVerdict::Inconclusive, 200, 0.4)).contains("40% alike"));
        // An error says what the replay reported, or that it got nothing; no result is made up.
        assert_eq!(
            explain(&row(MatrixVerdict::Error, 0, 0.0)),
            "The replay got no usable reply."
        );
        // A replay that never went out says what to check, once.
        let mut failed = row(MatrixVerdict::Error, 0, 0.0);
        failed.replay_traffic_id = None;
        failed.error_detail = Some("The replay failed or was skipped.".to_string());
        assert_eq!(
            explain(&failed),
            "The replay failed or was skipped. Check the scope and the network policy, then run again."
        );
    }
}

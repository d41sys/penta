//! The one row above the grid (Open Suite's HTTP history): the search, the count of matching
//! exchanges, then Filter (status, methods, MIME, tools, colours, extensions, HTTPQL and the
//! saved filters in a panel), Table settings (the columns) and "More" (HAR, purges). What
//! acts on one exchange is in its message menu; Send to Repeater is also in the island's
//! header.

use weft::kit::MenuOption;
use weft::{
    Act, Align, Builtin, Cross, Cx, El, Placement, Side, Theme, col, overlay, row, wrap_row,
};

use super::actions::{self as a, set_filter};
use super::{Log, Open, Panel, Paused, grid, import};
use crate::App;
use ui::{self, Item, Kind, Tokens};

const HTTPQL_EXAMPLE: &str =
    "method == \"POST\" and status >= 500 and resp.body matches /exception/i";
const SEARCH_PLACEHOLDER: &str = "Search URL, headers and bodies";
/// The placeholder in a field too narrow for the whole one.
const SEARCH_SHORT: &str = "Search";
const PURGE_PLACEHOLDER: &str = "Host to purge (e.g. 127.0.0.1:3000)";
/// The search field's least width.
const SEARCH_MIN_W: f32 = 120.0;
const SEARCH_NARROWEST_W: f32 = 56.0;
/// The least search width that holds its short placeholder.
const SEARCH_SHORT_MIN_W: f32 = 112.0;
/// The Filter panel's width.
pub(super) const FILTER_W: f32 = 640.0;
/// The HTTPQL reference's width.
const HELP_W: f32 = 480.0;

/// How wide sans `words` of the body size are.
fn words_w(t: &Theme, words: &str) -> f32 {
    ui::text_w(Tokens::of(t).text.body.size, words)
}

/// How wide a control holding `words` (and an icon) is, on the side of too wide.
pub(super) fn control_w(t: &Theme, words: &str, icon: bool) -> f32 {
    let tk = Tokens::of(t);
    words_w(t, words) + 2.0 * tk.block + if icon { tk.icon + tk.gap } else { 0.0 }
}

/// How wide a select is: its longest option and the chevron.
fn select_w<'a>(t: &Theme, options: impl IntoIterator<Item = &'a str>) -> f32 {
    let tk = Tokens::of(t);
    let longest = options
        .into_iter()
        .map(|o| words_w(t, o))
        .fold(0.0, f32::max);
    longest + tk.block + tk.gap + tk.control_h
}

/// A chip of a panel: it wraps with its neighbours.
fn panel_chip(
    cx: &Cx,
    key: impl Into<String>,
    label: &str,
    on: bool,
    f: impl Fn(&mut App, &mut Act) + 'static,
) -> El<App> {
    ui::chip_toggle(cx, &key.into(), label, on)
        .on_change(move |s: &mut App, act, _| f(s, act))
        .build(cx)
}

fn set_open(s: &mut App, log: Log, which: Open, on: bool) {
    log.of_mut(s).open = if on { Some(which) } else { None };
}

pub(super) fn set_panel(s: &mut App, log: Log, panel: Panel, on: bool) {
    log.of_mut(s).open = None;
    log.of_mut(s).panel = if on { panel } else { Panel::None };
    log.of_mut(s).filter_opened =
        (log.of_mut(s).panel == Panel::Filter).then(|| log.of_mut(s).filter.clone());
}

/// The search field, `w` wide, the long placeholder where it fits; Escape clears it.
fn search_field(app: &App, cx: &Cx, log: Log, w: f32, wide: bool) -> El<App> {
    row()
        .w(w)
        .on_key(move |s: &mut App, ev| {
            if ev.key == "Escape" && !log.of_mut(s).filter.search.is_empty() {
                set_filter(s, log, |f| f.search.clear());
                return true;
            }
            false
        })
        .child(
            ui::field(
                cx,
                &log.key("search"),
                "Search traffic text",
                log.of(app).filter.search.clone(),
            )
            .placeholder(if wide {
                SEARCH_PLACEHOLDER
            } else if w >= SEARCH_SHORT_MIN_W {
                SEARCH_SHORT
            } else {
                ""
            })
            .leading_icon(Builtin::Search)
            .clearable(true)
            .on_change(move |s: &mut App, _, v| set_filter(s, log, |f| f.search = v))
            .build(cx)
            .w_full(),
        )
}

/// How many exchanges match, and its width.
fn count(app: &App, cx: &Cx, log: Log) -> (El<App>, f32, String) {
    let t = cx.theme();
    let (total, unread) = (log.of(app).total, log.of(app).unread);
    let mut words = ui::count_label(
        usize::try_from(total).unwrap_or(usize::MAX),
        "exchange",
        "exchanges",
    );
    if unread > 0 {
        words.push_str(" · ");
        words.push_str(&app.format("history.unread", &[("count", &unread)]));
    }
    let w = ui::data_w(Tokens::of(t).text.label.size, &words);
    let el = ui::text::figure(t, words.clone())
        .key(log.key("count"))
        .color(t.colors.text_muted);
    (el, w, words)
}

/// The "More" entries: HAR export, the import of a file, and the purges. Copy as code and the rest of what acts on
/// one exchange are in the message menu.
fn more_entries(app: &App, log: Log) -> Vec<MenuOption<App>> {
    let total = log.of(app).total > 0;
    let mut entries = vec![
        MenuOption::new("Export HAR")
            .icon(Builtin::Download)
            .disabled(!total)
            .on_press(move |s: &mut App, _| a::export_har(s, log)),
        MenuOption::new("Import HAR or Burp XML…")
            .icon(Builtin::Plus)
            .disabled(app.host.is_none() || log.of(app).importing)
            .on_press(move |_: &mut App, act: &mut Act| import::choose(act, log)),
    ];
    if log == Log::Logger {
        entries.push(
            MenuOption::new("Export CSV")
                .icon(Builtin::Download)
                .disabled(!total)
                .on_press(move |s: &mut App, _| crate::panes::logger::export_csv(s)),
        );
    }
    entries.extend([
        MenuOption::separator(),
        MenuOption::new("Purge host…")
            .icon(Builtin::Trash)
            .disabled(!total)
            .on_press(move |s: &mut App, _| set_panel(s, log, Panel::Purge, true)),
        MenuOption::new("Purge all…")
            .icon(Builtin::Trash)
            .danger(true)
            .disabled(!total)
            .on_press(move |s: &mut App, _| log.of_mut(s).confirm_purge_all = true),
    ]);
    entries
}

/// The Logger's Live switch: new traffic appears as it is stored, or the table is frozen and
/// counts what is stored meanwhile.
fn live_item(app: &App, cx: &Cx, log: Log) -> (Item<App>, f32) {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let paused = log.of(app).paused;
    let label = match paused {
        None => "Live".to_string(),
        Some(Paused { new: 0, .. }) => "Paused".to_string(),
        Some(Paused { new, .. }) => format!("Paused, {new} new"),
    };
    let tip = if paused.is_some() {
        "The table is frozen; traffic is still being stored. Press to resume and show it."
    } else {
        "New traffic appears as it is stored. Pausing freezes the table; traffic is still stored."
    };
    let w = tk.control_h + ui::space::XS + tk.gap + ui::text_w(tk.text.label.size, &label);
    let switch = row()
        .key(log.key("live-switch"))
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::switch(log.key("live"), "Live")
                .on(paused.is_none())
                .hide_label()
                .on_change(move |s: &mut App, _, _| super::toggle_live(s, log))
                .build(cx),
        )
        .child(
            ui::text::label(t, label)
                .key(log.key("live-label"))
                .tabular_nums()
                .color(if paused.is_none() {
                    t.colors.text_strong
                } else {
                    t.colors.text_muted
                }),
        )
        .tooltip(tip);
    let item = Item::new(switch, w).fold(
        1,
        MenuOption::new("Live tail")
            .checked(paused.is_none())
            .on_press(move |s: &mut App, _| super::toggle_live(s, log)),
    );
    (item, w)
}

/// The row: search, the count, Filter, Table settings, More.
pub fn view(app: &App, cx: &Cx, log: Log) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = log.of(app);
    let width = app.pane_width(cx, log.pane());
    let room = width - 2.0 * tk.inset;
    let (count, count_w, count_words) = count(app, cx, log);
    // The search takes what the ends leave, up to the width of its long placeholder.
    let live = (log == Log::Logger).then(|| live_item(app, cx, log));
    let live_w = live.as_ref().map_or(0.0, |(_, w)| w + tk.gap);
    let buttons_w = 3.0 * (tk.control_h + tk.gap);
    let ends_w = count_w + live_w + buttons_w + tk.gap;
    let wanted = control_w(t, SEARCH_PLACEHOLDER, true) + tk.gap;
    // The count and Live fold into More before the search gives up its least width; in an
    // island too narrow for even that, the search takes what the buttons leave.
    let least_w = SEARCH_MIN_W.min(room - buttons_w).max(SEARCH_NARROWEST_W);
    let search_w = (room - ends_w).clamp(least_w, wanted.max(least_w));
    let filter_open = h.panel == Panel::Filter;
    let columns_open = h.panel == Panel::Columns;
    let filter = filter_open.then(|| super::filter_panel::build(app, cx, log));
    let columns = columns_open.then(|| columns_panel(app, cx, log));
    let mut bar = ui::toolbar(&log.key("search-row"), width)
        .start(Item::new(
            search_field(app, cx, log, search_w, search_w >= wanted),
            search_w,
        ))
        .end(Item::new(count, count_w).fold_info(0, count_words))
        .filter(
            cx,
            &log.key("chip-filter"),
            h.filter.describe().len() + usize::from(!h.filter.expression.is_empty()),
            move |s, on| set_panel(s, log, Panel::Filter, on),
            filter,
        )
        .table_settings(
            cx,
            &log.key("chip-columns"),
            move |s, on| set_panel(s, log, Panel::Columns, on),
            columns,
        );
    if let Some((live, _)) = live {
        bar = bar.start(live);
    }
    for e in more_entries(app, log) {
        bar = bar.more(e);
    }
    let mut out = col()
        .key(log.key("toolbar"))
        .w_full()
        .shrink(0.0)
        .child(bar.build(app, cx))
        .children(import::report_dialog(app, cx, log));
    if h.panel == Panel::Purge {
        out = out.child(purge_panel(app, cx, log));
    }
    out
}

/// Chips and fields that wrap at the gap.
fn group(cx: &Cx) -> El<App> {
    wrap_row()
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .align(Align::Center)
}

/// The HTTPQL field with its reference chip and Clear, its error under it, and the saved
/// expressions, in a filter panel `panel_w` wide.
pub(super) fn httpql_block(app: &App, cx: &Cx, log: Log, panel_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = log.of(app);
    let field = row()
        .grow(1.0)
        .min_w(0.0)
        .on_key(move |s: &mut App, ev| {
            let h = log.of_mut(s);
            if ev.key == "Escape" && h.httpql_draft != h.filter.expression {
                h.httpql_draft.clone_from(&h.filter.expression);
                return true;
            }
            false
        })
        .child(
            ui::field(
                cx,
                &log.key("httpql"),
                "HTTPQL filter",
                h.httpql_draft.clone(),
            )
            .placeholder(if panel_w >= FILTER_W {
                "HTTPQL, Enter applies"
            } else {
                "HTTPQL"
            })
            .invalid(h.httpql_error.is_some())
            .on_change(move |s: &mut App, _, v| log.of_mut(s).httpql_draft = v)
            .on_submit(move |s: &mut App, _| {
                let draft = log.of_mut(s).httpql_draft.clone();
                a::apply_expression(s, log, &draft);
            })
            .build(cx)
            .w_full(),
        );
    let mut line = row().w_full().gap(tk.gap).align(Align::Center).child(field);
    if !h.httpql_draft.is_empty() || !h.filter.expression.is_empty() {
        line = line.child(
            ui::icon_button(
                cx,
                &log.key("httpql-clear"),
                "Clear filter expression",
                Builtin::Close,
            )
            .on_press(move |s: &mut App, _| a::apply_expression(s, log, ""))
            .build(cx),
        );
    }
    line = line.child(panel_chip(
        cx,
        log.key("httpql-help"),
        "Reference",
        h.httpql_help,
        move |s, _| {
            let h = log.of_mut(s);
            h.httpql_help = !h.httpql_help;
        },
    ));
    let mut out = col().w_full().gap(tk.gap).child(line);
    if let Some(e) = &h.httpql_error {
        out = out.child(
            ui::text::caption(t, e.clone())
                .key(log.key("httpql-error"))
                .color(t.colors.danger)
                .tooltip(e.clone())
                .w_full(),
        );
    }
    let saved_label = "Saved expressions…";
    let name = h.expression_name.trim();
    let can_save = !name.is_empty() && !h.httpql_draft.trim().is_empty();
    let can_delete = h.expressions.iter().any(|e| e.name == name);
    out.child(
        group(cx)
            .child(
                ui::select(&log.key("httpql-saved"), saved_label)
                    .options(h.expressions.iter().map(|e| e.name.clone()))
                    .open(h.open == Some(Open::Expressions))
                    .on_open(move |s: &mut App, on| set_open(s, log, Open::Expressions, on))
                    .on_choose(move |s: &mut App, at| a::choose_expression(s, log, at))
                    .max_w(select_w(
                        t,
                        std::iter::once(saved_label)
                            .chain(h.expressions.iter().map(|e| e.name.as_str())),
                    ))
                    .build(cx),
            )
            .child(
                ui::field(
                    cx,
                    &log.key("httpql-name"),
                    "Saved expression name",
                    h.expression_name.clone(),
                )
                .placeholder("Name")
                .on_change(move |s: &mut App, _, v| log.of_mut(s).expression_name = v)
                .build(cx)
                .w(control_w(t, "Expression name", false)),
            )
            .child(
                ui::button_row(&log.key("httpql-actions"))
                    .button(&log.key("httpql-delete"), "Delete", Kind::Ghost, move |b| {
                        b.disabled(!can_delete)
                            .on_press(move |s: &mut App, _| a::delete_expression(s, log))
                    })
                    .button(&log.key("httpql-save"), "Save", Kind::Primary, move |b| {
                        b.disabled(!can_save)
                            .on_press(move |s: &mut App, _| a::save_expression(s, log))
                    })
                    .build(cx),
            ),
    )
}

/// The saved filters: the list, a name for the next one, Save and Delete.
pub(super) fn preset_row(app: &App, cx: &Cx, log: Log) -> El<App> {
    let t = cx.theme();
    let h = log.of(app);
    let presets_label = "Saved filters…";
    let name = h.preset_name.trim();
    let can_delete = h.presets.iter().any(|p| p.name == name);
    let nameless = name.is_empty();
    group(cx)
        .child(
            ui::select(&log.key("presets"), presets_label)
                .options(h.presets.iter().map(|p| p.name.clone()))
                .open(h.open == Some(Open::Presets))
                .on_open(move |s: &mut App, on| set_open(s, log, Open::Presets, on))
                .on_choose(move |s: &mut App, at| a::choose_preset(s, log, at))
                .max_w(select_w(
                    t,
                    std::iter::once(presets_label).chain(h.presets.iter().map(|p| p.name.as_str())),
                ))
                .build(cx),
        )
        .child(
            ui::field(
                cx,
                &log.key("preset-name"),
                "Filter name",
                h.preset_name.clone(),
            )
            .placeholder("Name")
            .on_change(move |s: &mut App, _, v| log.of_mut(s).preset_name = v)
            .build(cx)
            .w(control_w(t, "Filter name", false)),
        )
        .child(
            ui::button_row(&log.key("preset-actions"))
                .button(&log.key("preset-delete"), "Delete", Kind::Ghost, move |b| {
                    b.disabled(!can_delete)
                        .on_press(move |s: &mut App, _| a::delete_preset(s, log))
                })
                .button(&log.key("preset-save"), "Save", Kind::Primary, move |b| {
                    b.disabled(nameless)
                        .on_press(move |s: &mut App, _| a::save_preset(s, log))
                })
                .build(cx),
        )
}

/// The Table settings panel: the grid's columns.
fn columns_panel(app: &App, cx: &Cx, log: Log) -> El<App> {
    let cols: Vec<ui::Column<'_>> = grid::COLS
        .iter()
        .enumerate()
        .map(|(i, c)| ui::Column {
            id: c.id,
            title: c.title,
            shown: log.of(app).shown[i],
        })
        .collect();
    let defaults = {
        let mut d = [false; grid::COLS.len()];
        grid::apply_columns(&mut d, &grid::default_columns());
        d
    };
    let changed = log.of(app).shown != defaults;
    ui::popover_panel(
        &log.key("columns-panel"),
        &log.key("chip-columns"),
        "Table settings",
    )
    .width(ui::space::XXL * 7.0)
    .child(ui::table_settings(
        cx,
        &log.key("col"),
        &cols,
        move |s: &mut App, _, i| a::toggle_column(s, log, i),
    ))
    .on_reset(changed, move |s: &mut App, _| {
        for (i, wanted) in defaults.iter().enumerate() {
            if log.of_mut(s).shown[i] != *wanted {
                a::toggle_column(s, log, i);
            }
        }
    })
    .on_close(move |s: &mut App, _| set_panel(s, log, Panel::None, false))
    .build(cx)
}

/// "Purge host…": the host to purge (the selected row's by default) and Purge Host, under
/// "More".
fn purge_panel(app: &App, cx: &Cx, log: Log) -> El<App> {
    let t = cx.theme();
    let h = log.of(app);
    let placeholder = h
        .selected_row()
        .map_or(PURGE_PLACEHOLDER, |r| r.record.host.as_str());
    let host = ui::field(
        cx,
        &log.key("purge-host"),
        PURGE_PLACEHOLDER,
        h.purge_host.clone(),
    )
    .placeholder(placeholder)
    .on_change(move |s: &mut App, _, v| log.of_mut(s).purge_host = v)
    .on_submit(move |s: &mut App, _| {
        let host = log.of_mut(s).purge_host.trim().to_string();
        if !host.is_empty() {
            a::purge(s, log, Some(host));
        }
    })
    .build(cx)
    .w_full();
    ui::popover_panel(
        &log.key("purge-panel"),
        &log.key("search-row-more"),
        "Purge host",
    )
    .child(
        ui::text::body(
            t,
            format!(
                "Deletes every recorded exchange of the host. It cannot be undone. {}",
                cx.text("settings.backups.purge_note")
            ),
        )
        .color(t.colors.text_muted),
    )
    .child(host)
    .child(
        row().w_full().child(weft::el().grow(1.0)).child(
            ui::button(cx, &log.key("purge-one"), "Purge host", Kind::Danger)
                .disabled(h.total == 0 || h.purge_host.trim().is_empty())
                .on_press(move |s: &mut App, _| {
                    let host = log.of_mut(s).purge_host.trim().to_string();
                    a::purge(s, log, Some(host));
                    set_panel(s, log, Panel::None, false);
                })
                .build(cx),
        ),
    )
    .on_close(move |s: &mut App, _| set_panel(s, log, Panel::None, false))
    .build(cx)
}

/// The HTTPQL reference under its chip (`FilterLanguageHelp`).
fn httpql_help(cx: &Cx, log: Log) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let name_w = ui::text_w(tk.text.label.size, "Operators");
    let entry = |k: &str, v: &str| {
        row()
            .gap(tk.gap)
            .w_full()
            .child(ui::text::label(t, k).w(name_w).shrink(0.0))
            .child(ui::text::data(t, v).max_lines(u32::MAX).grow(1.0).w(0.0))
    };
    overlay()
        .key(log.key("httpql-reference"))
        .anchor(log.key("httpql-help"))
        .placement(
            Placement::default()
                .side(Side::Bottom)
                .cross(Cross::End)
                .gap(ui::space::XS)
                .margin(ui::space::SM),
        )
        .on_dismiss(move |s: &mut App| log.of_mut(s).httpql_help = false)
        .w(HELP_W)
        .pad(tk.block)
        .radius(tk.radius.control)
        .fill(t.colors.raised)
        .shadow(t.shadows.high)
        .child(
            col()
                .w_full()
                .gap(tk.gap)
                .child(ui::text::body_strong(t, "HTTPQL"))
                .child(entry(
                    "Fields",
                    "method host path url status code length mime title ext tool duration params tls color note tag tags bookmarked has_note id; req. / resp. prefixes (req.host, resp.code), req.header resp.header req.headers resp.headers req.body resp.body req resp",
                ))
                .child(entry(
                    "Operators",
                    "= ~ field:value (contains for text, equals for numbers), == != (whole value), < <= > >=, contains startswith endswith matches",
                ))
                .child(entry(
                    "Values",
                    "\"text\" or 'text', bare words (up to the next space or paren), numbers, true / false, /regex/i after matches == !=",
                ))
                .child(entry("Logic", "and or not (or && || !), parentheses"))
                .child(entry(
                    "Text",
                    "a bare word or quoted string that is not a field searches method, host, path, note and tags",
                ))
                .child(entry(
                    "Examples",
                    &format!(
                        "{HTTPQL_EXAMPLE}\nreq.host:127.0.0.1:3000 and resp.code>=400\nadmin and not tag:reviewed"
                    ),
                ))
                .child(
                    ui::text::caption(
                        t,
                        "String comparisons ignore case. A field alone is true when non-empty, non-zero or true. Press Enter to apply.",
                    )
                    .max_lines(u32::MAX),
                ),
        )
}

/// The HTTPQL reference and the Purge All confirmation, when open.
pub fn overlays(app: &App, cx: &Cx, log: Log) -> Vec<El<App>> {
    let mut out = Vec::new();
    if log.of(app).httpql_help && log.of(app).panel == Panel::Filter {
        out.push(httpql_help(cx, log));
    }
    if log.of(app).confirm_delete.len() > 1 {
        let n = log.of(app).confirm_delete.len();
        out.extend(
            ui::dialog(log.key("delete-confirm"), format!("Delete {n} items?"))
                .field(ui::text::body(
                    cx.theme(),
                    format!(
                        "This deletes {n} recorded exchanges from this workspace. It cannot be undone. {}",
                        cx.text("settings.backups.keep_note")
                    ),
                ))
                .primary("Delete", move |s: &mut App, _| {
                    let ids = std::mem::take(&mut log.of_mut(s).confirm_delete);
                    a::delete(s, log, ids);
                })
                .danger(true)
                .on_dismiss(move |s: &mut App, _| log.of_mut(s).confirm_delete.clear())
                .build(cx),
        );
    }
    if log.of(app).confirm_purge_all {
        out.extend(
            ui::dialog(log.key("purge-confirm"), "Purge all traffic?")
                .field(ui::text::body(
                    cx.theme(),
                    format!(
                        "This deletes all {} recorded exchanges of this workspace. It cannot be undone. {}",
                        log.of(app).total,
                        cx.text("settings.backups.purge_note")
                    ),
                ))
                .primary("Purge All", move |s: &mut App, _| {
                    log.of_mut(s).confirm_purge_all = false;
                    a::purge(s, log, None);
                })
                .danger(true)
                .on_dismiss(move |s: &mut App, _| log.of_mut(s).confirm_purge_all = false)
                .build(cx),
        );
    }
    out
}

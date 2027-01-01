//! HTTP history's tools in the island header: the search, the count of matching
//! exchanges, then Filter (status, methods, MIME, tools, colours, extensions, HTTPQL and the
//! saved filters in a panel), Table settings (the columns) and "More" (HAR, purges). What
//! acts on one exchange is in its message menu; Send to Repeater is also in the header.

use weft::kit::MenuOption;
use weft::{
    Act, Align, Builtin, Cross, Cx, El, Placement, Side, Theme, col, overlay, row, wrap_row,
};

use super::actions::{self as a, set_filter};
use super::{Log, Open, Panel, Paused, grid, import, own, values};
use crate::App;
use ui::{self, Kind, Size, Tokens};

const HTTPQL_EXAMPLE: &str =
    "method == \"POST\" and status >= 500 and resp.body matches /exception/i";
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

/// The "More" entries: HAR export, the import of a file, and the purges. Copy as code and the rest of what acts on
/// one exchange are in the message menu.
fn more_entries(app: &App, cx: &Cx, log: Log) -> Vec<MenuOption<App>> {
    let total = log.of(app).total > 0;
    let mut entries = vec![
        MenuOption::new(cx.text("history.values.menu"))
            .icon(Builtin::Search)
            .disabled(!total)
            .on_press(move |s: &mut App, _| values::open(s, log)),
        MenuOption::new(cx.text("history.more.export_har"))
            .icon(Builtin::Download)
            .disabled(!total)
            .on_press(move |s: &mut App, _| a::export_har(s, log)),
        MenuOption::new(cx.text("history.more.import"))
            .icon(Builtin::Plus)
            .disabled(app.host.is_none() || log.of(app).importing)
            .on_press(move |s: &mut App, act: &mut Act| import::choose(s, act, log)),
    ];
    if log == Log::Logger {
        entries.push(
            MenuOption::new(cx.text("logger.export_csv"))
                .icon(Builtin::Download)
                .disabled(!total)
                .on_press(move |s: &mut App, _| crate::panes::logger::export_csv(s)),
        );
    }
    entries.extend([
        MenuOption::separator(),
        MenuOption::new(cx.text("history.more.purge_host"))
            .icon(Builtin::Trash)
            .disabled(!total)
            .on_press(move |s: &mut App, _| set_panel(s, log, Panel::Purge, true)),
        MenuOption::new(cx.text("history.more.purge_all"))
            .icon(Builtin::Trash)
            .danger(true)
            .disabled(!total)
            .on_press(move |s: &mut App, _| log.of_mut(s).confirm_purge_all = true),
    ]);
    entries
}

/// The Logger's Live switch: new traffic appears as it is stored, or the table is frozen and
/// counts what is stored meanwhile. With its width.
fn live_switch(app: &App, cx: &Cx, log: Log) -> (El<App>, f32) {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let paused = log.of(app).paused;
    let label = match paused {
        None => cx.text("logger.live").to_string(),
        Some(Paused { new: 0, .. }) => cx.text("logger.paused").to_string(),
        Some(Paused { new, .. }) => cx.format("logger.paused_new", &[("count", &new)]),
    };
    let tip = cx.text(if paused.is_some() {
        "logger.paused_tip"
    } else {
        "logger.live_tip"
    });
    let w = tk.control_h + ui::space::XS + tk.gap + ui::text_w(tk.text.label.size, &label);
    let switch = row()
        .key(log.key("live-switch"))
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::switch(log.key("live"), cx.text("logger.live"))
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
    (switch, w)
}

/// The island header's tools: Live (the Logger's), search, the count of matching exchanges,
/// Filter, Table settings, Send to Repeater and More (HAR, purges).
pub(super) fn header_tools(app: &App, cx: &Cx, log: Log) -> ui::HeaderTools<App> {
    let h = log.of(app);
    let filtering = h.picked.is_some()
        || !h.filter.describe().is_empty()
        || !h.filter.expression.is_empty()
        || !h.filter.search.is_empty();
    let mut out = ui::header_tools(&log.key("search-row"));
    if log == Log::Logger {
        let (switch, w) = live_switch(app, cx, log);
        out = out.control(switch, w);
    }
    let filter = (h.panel == Panel::Filter).then(|| super::filter_panel::build(app, cx, log));
    let columns = (h.panel == Panel::Columns).then(|| columns_panel(app, cx, log));
    // An empty log keeps only what says how it will be read; with rows, or a filter that
    // hides them all, the search, the count and Send to Repeater join.
    let some = !h.rows.is_empty() || filtering || h.unread > 0;
    if some {
        let total = usize::try_from(h.total).unwrap_or(usize::MAX);
        let mut count = cx.plural("history.exchanges", total as f64, &[("count", &total)]);
        if h.unread > 0 {
            count.push_str(" · ");
            count.push_str(&cx.format("history.unread", &[("count", &h.unread)]));
        }
        if h.unsorted > 0 {
            count.push_str(" · ");
            count.push_str(&cx.format(
                "history.own.sorted_first",
                &[("count", &domain::store::MAX_SORTED_BY_VALUE)],
            ));
        }
        out = out
            .search(
                &log.key("search"),
                cx.text("history.search"),
                &h.filter.search,
                move |s: &mut App, v| set_filter(s, log, |f| f.search = v),
            )
            .count(count);
    }
    out = out
        .filter(
            &log.key("chip-filter"),
            (h.filter.describe().len() + usize::from(!h.filter.expression.is_empty()))
                .saturating_sub(usize::from(!h.filter.search.is_empty())),
            move |s, on| set_panel(s, log, Panel::Filter, on),
            filter,
        )
        .table_settings(
            &log.key("chip-columns"),
            move |s, on| set_panel(s, log, Panel::Columns, on),
            columns,
        );
    if some {
        let none = h.selected().is_none();
        let send = move |s: &mut App, act: &mut Act| {
            let selected = log.of(s).selected();
            a::send_to_repeater(s, act, log, selected);
        };
        // A narrow header keeps it in More (and the row menu).
        if Size::of(app.pane_width(cx, log.pane())) == Size::Compact {
            out = out.more(
                MenuOption::new(cx.text("history.send_repeater"))
                    .icon(Builtin::Send)
                    .disabled(none)
                    .on_press(send),
            );
        } else {
            out = out.tool(
                &log.key("to-repeater"),
                cx.text("history.send_repeater"),
                Builtin::Send,
                none,
                send,
            );
        }
    }
    for e in more_entries(app, cx, log) {
        out = out.more(e);
    }
    out
}

/// What opens under the header: the report of an import and the purge question.
pub fn view(app: &App, cx: &Cx, log: Log) -> El<App> {
    let mut out = col()
        .key(log.key("toolbar"))
        .w_full()
        .shrink(0.0)
        .children(import::report_dialog(app, cx, log));
    if let Some(picked) = &log.of(app).picked {
        out = out.child(picked_line(cx, log, picked));
    }
    if log.of(app).panel == Panel::Purge {
        out = out.child(purge_panel(app, cx, log));
    }
    out
}

/// Which value the rows are narrowed to, and the way back.
fn picked_line(cx: &Cx, log: Log, picked: &super::Picked) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let value: String = ui::text::sanitize_display(picked.value.as_str())
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let words = cx.plural(
        "history.values.showing",
        picked.ids.len() as f64,
        &[("count", &picked.ids.len()), ("value", &value)],
    );
    row()
        .key(log.key("picked"))
        .w_full()
        .pad_xy(tk.inset, ui::space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::text::body(t, words.clone())
                .key(log.key("picked-words"))
                .max_lines(1)
                .tooltip(words)
                .w(0.0)
                .grow(1.0),
        )
        .child(
            ui::icon_button(
                cx,
                &log.key("picked-clear"),
                cx.text("history.values.clear"),
                Builtin::Close,
            )
            .on_press(move |s: &mut App, _| {
                log.of_mut(s).picked = None;
                super::reload(s, log);
            })
            .build(cx),
        )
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
                cx.text("history.httpql.name"),
                h.httpql_draft.clone(),
            )
            .placeholder(if panel_w >= FILTER_W {
                cx.text("history.httpql.hint")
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
                cx.text("history.httpql.clear"),
                Builtin::Close,
            )
            .on_press(move |s: &mut App, _| a::apply_expression(s, log, ""))
            .build(cx),
        );
    }
    line = line.child(panel_chip(
        cx,
        log.key("httpql-help"),
        cx.text("history.httpql.reference"),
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
    let saved_label = cx.text("history.httpql.saved");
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
                    cx.text("history.httpql.saved_name"),
                    h.expression_name.clone(),
                )
                .placeholder(cx.text("ui.name"))
                .on_change(move |s: &mut App, _, v| log.of_mut(s).expression_name = v)
                .build(cx)
                .w(control_w(
                    t,
                    cx.text("history.httpql.expression_name"),
                    false,
                )),
            )
            .child(
                ui::button_row(&log.key("httpql-actions"))
                    .button(
                        &log.key("httpql-delete"),
                        cx.text("ui.delete"),
                        Kind::Ghost,
                        move |b| {
                            b.disabled(!can_delete)
                                .on_press(move |s: &mut App, _| a::delete_expression(s, log))
                        },
                    )
                    .button(
                        &log.key("httpql-save"),
                        cx.text("ui.save"),
                        Kind::Primary,
                        move |b| {
                            b.disabled(!can_save)
                                .on_press(move |s: &mut App, _| a::save_expression(s, log))
                        },
                    )
                    .build(cx),
            ),
    )
}

/// The saved filters: the list, a name for the next one, Save and Delete.
pub(super) fn preset_row(app: &App, cx: &Cx, log: Log) -> El<App> {
    let t = cx.theme();
    let h = log.of(app);
    let presets_label = cx.text("history.presets.choose");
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
                cx.text("history.presets.name"),
                h.preset_name.clone(),
            )
            .placeholder(cx.text("ui.name"))
            .on_change(move |s: &mut App, _, v| log.of_mut(s).preset_name = v)
            .build(cx)
            .w(control_w(t, cx.text("history.presets.name"), false)),
        )
        .child(
            ui::button_row(&log.key("preset-actions"))
                .button(
                    &log.key("preset-delete"),
                    cx.text("ui.delete"),
                    Kind::Ghost,
                    move |b| {
                        b.disabled(!can_delete)
                            .on_press(move |s: &mut App, _| a::delete_preset(s, log))
                    },
                )
                .button(
                    &log.key("preset-save"),
                    cx.text("ui.save"),
                    Kind::Primary,
                    move |b| {
                        b.disabled(nameless)
                            .on_press(move |s: &mut App, _| a::save_preset(s, log))
                    },
                )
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
            title: cx.text(c.title_key),
            shown: log.of(app).shown[i],
        })
        .collect();
    let defaults = {
        let mut d = [false; grid::COLS.len()];
        grid::apply_columns(&mut d, &grid::default_columns());
        d
    };
    let changed = log.of(app).shown != defaults;
    let own = own::manage(app, cx, log);
    ui::popover_panel(
        &log.key("columns-panel"),
        &log.key("chip-columns"),
        cx.text("history.columns.title"),
    )
    .width(ui::space::XXL * 8.0)
    // First: below the long list of the catalog's they would be out of sight.
    .child(own)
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
        .map_or(cx.text("history.purge.host"), |r| r.record.host.as_str());
    let host = ui::field(
        cx,
        &log.key("purge-host"),
        cx.text("history.purge.host"),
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
        cx.text("history.purge.title"),
    )
    .child(
        ui::text::body(
            t,
            cx.format(
                "history.purge.body",
                &[("note", &cx.text("settings.backups.purge_note"))],
            ),
        )
        .color(t.colors.text_muted),
    )
    .child(host)
    .child(
        row().w_full().child(weft::el().grow(1.0)).child(
            ui::button(
                cx,
                &log.key("purge-one"),
                cx.text("history.purge.title"),
                Kind::Danger,
            )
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
    let name_w = [
        "history.help.fields",
        "history.help.operators",
        "history.help.values",
        "history.help.logic",
        "history.help.text",
        "history.help.examples",
        "history.help.many",
    ]
    .into_iter()
    .map(|key| ui::text_w(tk.text.label.size, cx.text(key)))
    .fold(0.0, f32::max);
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
                    cx.text("history.help.fields"),
                    cx.text("history.help.fields_text"),
                ))
                .child(entry(
                    cx.text("history.help.many"),
                    cx.text("history.help.many_text"),
                ))
                .child(entry(
                    cx.text("history.help.operators"),
                    cx.text("history.help.operators_text"),
                ))
                .child(entry(
                    cx.text("history.help.values"),
                    cx.text("history.help.values_text"),
                ))
                .child(entry(
                    cx.text("history.help.logic"),
                    cx.text("history.help.logic_text"),
                ))
                .child(entry(
                    cx.text("history.help.text"),
                    cx.text("history.help.text_text"),
                ))
                .child(entry(
                    cx.text("history.help.examples"),
                    &format!(
                        "{HTTPQL_EXAMPLE}\nreq.host:127.0.0.1:3000 and resp.code>=400\nadmin and not tag:reviewed\nresp.cookie_without:secure and account:alice"
                    ),
                ))
                .child(
                    ui::text::caption(t, cx.text("history.help.footer"))
                    .max_lines(u32::MAX),
                ),
        )
}

/// The HTTPQL reference and the Purge All confirmation, when open.
pub fn overlays(app: &App, cx: &Cx, log: Log) -> Vec<El<App>> {
    let mut out = own::editor(app, cx, log);
    out.extend(values::dialog(app, cx, log));
    if log.of(app).httpql_help && log.of(app).panel == Panel::Filter {
        out.push(httpql_help(cx, log));
    }
    if log.of(app).confirm_delete.len() > 1 {
        let n = log.of(app).confirm_delete.len();
        out.extend(
            ui::dialog(
                log.key("delete-confirm"),
                cx.format("history.delete.title", &[("count", &n)]),
            )
            .field(ui::text::body(
                cx.theme(),
                cx.format(
                    "history.delete.body",
                    &[
                        ("count", &n),
                        ("note", &cx.text("settings.backups.keep_note")),
                    ],
                ),
            ))
            .primary(cx.text("ui.delete"), move |s: &mut App, _| {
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
            ui::dialog(log.key("purge-confirm"), cx.text("history.purge.all_title"))
                .field(ui::text::body(
                    cx.theme(),
                    cx.format(
                        "history.purge.all_body",
                        &[
                            ("count", &log.of(app).total),
                            ("note", &cx.text("settings.backups.purge_note")),
                        ],
                    ),
                ))
                .primary(cx.text("history.purge.all"), move |s: &mut App, _| {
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

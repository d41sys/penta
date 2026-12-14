//! The one row above the grid (Open Suite's HTTP history): the search, the count of matching
//! exchanges, then Filter (status, methods, MIME, tools, colours, extensions, HTTPQL and the
//! saved filters in a panel), Table settings (the columns) and "More" (HAR, purges). What
//! acts on one exchange is in its message menu; Send to Repeater is also in the island's
//! header.

use penta_core::TrafficTool;
use penta_core::store::MimeClass;
use weft::kit::{AlertDialog, MenuOption};
use weft::{
    Act, Align, Builtin, Cross, Cx, El, Placement, Side, Theme, col, overlay, row, wrap_row,
};

use super::actions::{self as a, set_filter};
use super::filter::{
    FILTER_TOOLS, HistoryFilter, MIME_CLASSES, STATIC_EXTENSIONS, WRITE_METHODS, mime_label,
    toggle_in, tool_name,
};
use super::{Open, Panel, grid};
use crate::App;
use crate::panes::Pane;
use crate::theme;
use crate::ui::{self, Item, Kind, Tokens};

const HTTPQL_EXAMPLE: &str =
    "method == \"POST\" and status >= 500 and resp.body matches /exception/i";
const SEARCH_PLACEHOLDER: &str = "Search URL, headers and bodies";
/// The placeholder in a field too narrow for the whole one.
const SEARCH_SHORT: &str = "Search";
const PURGE_PLACEHOLDER: &str = "Host to purge (e.g. 127.0.0.1:3000)";
/// The search field's least width.
const SEARCH_MIN_W: f32 = 120.0;
/// The Filter panel's width.
const FILTER_W: f32 = 520.0;
/// The HTTPQL reference's width.
const HELP_W: f32 = 480.0;
/// The keys of the row's two panel buttons, which scripts press.
const FILTER_KEY: &str = "history-chip-filter";
const COLUMNS_KEY: &str = "history-chip-columns";
const ROW_KEY: &str = "history-search-row";

/// How wide sans `words` of the body size are.
fn words_w(t: &Theme, words: &str) -> f32 {
    ui::text_w(Tokens::of(t).text.body.size, words)
}

/// How wide a control holding `words` (and an icon) is, on the side of too wide.
fn control_w(t: &Theme, words: &str, icon: bool) -> f32 {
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

fn set_open(s: &mut App, which: Open, on: bool) {
    s.history.open = if on { Some(which) } else { None };
}

fn set_panel(s: &mut App, panel: Panel, on: bool) {
    s.history.open = None;
    s.history.panel = if on { panel } else { Panel::None };
    s.history.filter_opened = (s.history.panel == Panel::Filter).then(|| s.history.filter.clone());
}

/// The search field, `w` wide, the long placeholder where it fits; Escape clears it.
fn search_field(app: &App, cx: &Cx, w: f32, wide: bool) -> El<App> {
    row()
        .w(w)
        .on_key(|s: &mut App, ev| {
            if ev.key == "Escape" && !s.history.filter.search.is_empty() {
                set_filter(s, |f| f.search.clear());
                return true;
            }
            false
        })
        .child(
            ui::field(
                cx,
                "history-search",
                "Search traffic text",
                app.history.filter.search.clone(),
            )
            .placeholder(if wide {
                SEARCH_PLACEHOLDER
            } else {
                SEARCH_SHORT
            })
            .leading_icon(Builtin::Search)
            .clearable(true)
            .on_change(|s: &mut App, _, v| set_filter(s, |f| f.search = v))
            .build(cx)
            .w_full(),
        )
}

/// How many exchanges match, and its width.
fn count(app: &App, cx: &Cx) -> (El<App>, f32) {
    let t = cx.theme();
    let total = app.history.total;
    let words = if total == 1 {
        "1 exchange".to_string()
    } else {
        format!("{total} exchanges")
    };
    let w = ui::data_w(Tokens::of(t).text.label.size, &words);
    let el = ui::text::figure(t, words)
        .key("history-count")
        .color(t.colors.text_muted);
    (el, w)
}

/// The "More" entries: export HAR and the purges. Copy as code and the rest of what acts on
/// one exchange are in the message menu.
fn more_entries(app: &App) -> Vec<MenuOption<App>> {
    let total = app.history.total > 0;
    vec![
        MenuOption::new("Export HAR")
            .icon(Builtin::Download)
            .disabled(!total)
            .on_press(|s: &mut App, _| a::export_har(s)),
        MenuOption::separator(),
        MenuOption::new("Purge host…")
            .icon(Builtin::Trash)
            .disabled(!total)
            .on_press(|s: &mut App, _| set_panel(s, Panel::Purge, true)),
        MenuOption::new("Purge all…")
            .icon(Builtin::Trash)
            .danger(true)
            .disabled(!total)
            .on_press(|s: &mut App, _| s.history.confirm_purge_all = true),
    ]
}

/// The row: search, the count, Filter, Table settings, More.
pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = &app.history;
    let width = app.pane_width(cx, Pane::History);
    let room = width - 2.0 * tk.inset;
    let (count, count_w) = count(app, cx);
    // The search takes what the ends leave, up to the width of its long placeholder.
    let ends_w = count_w + 3.0 * (tk.control_h + tk.gap) + tk.gap;
    let wanted = control_w(t, SEARCH_PLACEHOLDER, true) + tk.gap;
    let search_w = (room - ends_w).clamp(SEARCH_MIN_W, wanted.max(SEARCH_MIN_W));
    let filter_open = h.panel == Panel::Filter;
    let columns_open = h.panel == Panel::Columns;
    let filter = filter_open.then(|| filter_panel(app, cx));
    let columns = columns_open.then(|| columns_panel(app, cx));
    let mut bar = ui::toolbar(ROW_KEY, width)
        .start(Item::new(
            search_field(app, cx, search_w, search_w >= wanted),
            search_w,
        ))
        .end(Item::new(count, count_w))
        .filter(
            cx,
            FILTER_KEY,
            h.filter.describe().len() + usize::from(!h.filter.expression.is_empty()),
            |s, on| set_panel(s, Panel::Filter, on),
            filter,
        )
        .table_settings(
            cx,
            COLUMNS_KEY,
            |s, on| set_panel(s, Panel::Columns, on),
            columns,
        );
    for e in more_entries(app) {
        bar = bar.more(e);
    }
    let mut out = col()
        .key("history-toolbar")
        .w_full()
        .shrink(0.0)
        .child(bar.build(app, cx));
    if h.panel == Panel::Purge {
        out = out.child(purge_panel(app, cx));
    }
    out
}

/// A labelled block of a panel: its name over its chips or fields.
fn block(cx: &Cx, name: &str, body: El<App>) -> El<App> {
    let t = cx.theme();
    col()
        .w_full()
        .gap(ui::space::XS)
        .child(ui::text::label(t, name))
        .child(body)
}

/// Chips and fields that wrap at the gap.
fn group(cx: &Cx) -> El<App> {
    wrap_row()
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .align(Align::Center)
}

fn mime_name(m: MimeClass) -> &'static str {
    m.as_db_str()
}

/// The HTTPQL field with its reference chip and Clear, its error under it, and the saved
/// expressions.
fn httpql_block(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = &app.history;
    let field = row()
        .grow(1.0)
        .min_w(0.0)
        .on_key(|s: &mut App, ev| {
            if ev.key == "Escape" && s.history.httpql_draft != s.history.filter.expression {
                s.history
                    .httpql_draft
                    .clone_from(&s.history.filter.expression);
                return true;
            }
            false
        })
        .child(
            ui::field(
                cx,
                "history-httpql",
                "HTTPQL filter",
                h.httpql_draft.clone(),
            )
            .placeholder("HTTPQL, Enter applies")
            .invalid(h.httpql_error.is_some())
            .on_change(|s: &mut App, _, v| s.history.httpql_draft = v)
            .on_submit(|s: &mut App, _| {
                let draft = s.history.httpql_draft.clone();
                a::apply_expression(s, &draft);
            })
            .build(cx)
            .w_full(),
        );
    let mut line = row().w_full().gap(tk.gap).align(Align::Center).child(field);
    if !h.httpql_draft.is_empty() || !h.filter.expression.is_empty() {
        line = line.child(
            ui::icon_button(
                cx,
                "history-httpql-clear",
                "Clear filter expression",
                Builtin::Close,
            )
            .on_press(|s: &mut App, _| a::apply_expression(s, ""))
            .build(cx),
        );
    }
    line = line.child(panel_chip(
        cx,
        "history-httpql-help",
        "Reference",
        h.httpql_help,
        |s, _| s.history.httpql_help = !s.history.httpql_help,
    ));
    let mut out = col().w_full().gap(tk.gap).child(line);
    if let Some(e) = &h.httpql_error {
        out = out.child(
            ui::text::caption(t, e.clone())
                .key("history-httpql-error")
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
                ui::select("history-httpql-saved", saved_label)
                    .options(h.expressions.iter().map(|e| e.name.clone()))
                    .open(h.open == Some(Open::Expressions))
                    .on_open(|s: &mut App, on| set_open(s, Open::Expressions, on))
                    .on_choose(a::choose_expression)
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
                    "history-httpql-name",
                    "Saved expression name",
                    h.expression_name.clone(),
                )
                .placeholder("Name")
                .on_change(|s: &mut App, _, v| s.history.expression_name = v)
                .build(cx)
                .w(control_w(t, "Expression name", false)),
            )
            .child(
                ui::button(cx, "history-httpql-save", "Save", Kind::Quiet)
                    .disabled(!can_save)
                    .on_press(|s: &mut App, _| a::save_expression(s))
                    .build(cx),
            )
            .child(
                ui::button(cx, "history-httpql-delete", "Delete", Kind::Ghost)
                    .disabled(!can_delete)
                    .on_press(|s: &mut App, _| a::delete_expression(s))
                    .build(cx),
            ),
    )
}

/// The Filter panel: what the quick chips set and the rest of the filter.
fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let h = &app.history;
    let f = &h.filter;
    let show = group(cx)
        .child(panel_chip(
            cx,
            "history-f-scope",
            "In scope only",
            f.in_scope_only,
            |s, _| {
                set_filter(s, |f| f.in_scope_only = !f.in_scope_only);
            },
        ))
        .child(panel_chip(
            cx,
            "history-f-response",
            "Hide items without response",
            f.hide_without_response,
            |s, _| set_filter(s, |f| f.hide_without_response = !f.hide_without_response),
        ))
        .child(panel_chip(
            cx,
            "history-f-404",
            "Hide 404s",
            f.hide_not_found,
            |s, _| set_filter(s, |f| f.hide_not_found = !f.hide_not_found),
        ))
        .child(panel_chip(
            cx,
            "history-f-params",
            "Only with parameters",
            f.only_with_params,
            |s, _| set_filter(s, |f| f.only_with_params = !f.only_with_params),
        ))
        .child(panel_chip(
            cx,
            "history-f-note",
            "Only with notes",
            f.has_note,
            |s, _| {
                set_filter(s, |f| f.has_note = !f.has_note);
            },
        ));
    let mut status = group(cx);
    for c in 1u8..=5 {
        status = status.child(panel_chip(
            cx,
            format!("history-f-{c}xx"),
            &format!("{c}xx"),
            f.status_classes.contains(&c),
            move |s, _| set_filter(s, |f| toggle_in(&mut f.status_classes, c)),
        ));
    }
    let write_only = f.write_only();
    status = status.child(panel_chip(
        cx,
        "history-f-write",
        "POST/PUT",
        write_only,
        move |s, _| {
            set_filter(s, |f| {
                f.methods = if write_only {
                    Vec::new()
                } else {
                    WRITE_METHODS.map(str::to_string).to_vec()
                }
            });
        },
    ));
    let mut mime = group(cx);
    for m in MIME_CLASSES {
        mime = mime.child(panel_chip(
            cx,
            format!("history-f-mime-{}", mime_name(m)),
            mime_label(m),
            f.mime_shown(m),
            move |s, _| set_filter(s, |f| f.toggle_mime(m)),
        ));
    }
    let mut tools = group(cx);
    for tool in FILTER_TOOLS {
        tools = tools.child(panel_chip(
            cx,
            format!("history-f-tool-{}", tool_name(tool)),
            tool_name(tool),
            f.tools.contains(&tool),
            move |s, _| set_filter(s, |f| toggle_in::<TrafficTool>(&mut f.tools, tool)),
        ));
    }
    let mut colors = group(cx);
    for name in theme::HIGHLIGHTS {
        let mut title = name.to_string();
        if let Some(first) = title.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        colors = colors.child(panel_chip(
            cx,
            format!("history-f-color-{name}"),
            &title,
            f.colors.iter().any(|c| c == name),
            move |s, _| set_filter(s, |f| toggle_in(&mut f.colors, name.to_string())),
        ));
    }
    let hide_static = f.hides_static();
    let show_ph = "Show only: html, php";
    let hide_ph = "Hide: png, css";
    let extensions = group(cx)
        .child(
            ui::field(
                cx,
                "history-f-show",
                "Show only extensions",
                f.show_extensions.clone(),
            )
            .placeholder(show_ph)
            .on_change(|s: &mut App, _, v| set_filter(s, |f| f.show_extensions = v))
            .build(cx)
            .w(control_w(t, show_ph, false)),
        )
        .child(
            ui::field(
                cx,
                "history-f-hide",
                "Hide extensions",
                f.hide_extensions.clone(),
            )
            .placeholder(hide_ph)
            .on_change(|s: &mut App, _, v| set_filter(s, |f| f.hide_extensions = v))
            .build(cx)
            .w(control_w(t, hide_ph, false)),
        )
        .child(panel_chip(
            cx,
            "history-f-static",
            "Hide static",
            hide_static,
            move |s, _| {
                set_filter(s, |f| {
                    f.hide_extensions = if hide_static {
                        String::new()
                    } else {
                        STATIC_EXTENSIONS.to_string()
                    }
                });
            },
        ));
    let search = group(cx)
        .child(panel_chip(
            cx,
            "history-f-regex",
            "Regex",
            f.search_regex,
            |s, _| {
                set_filter(s, |f| f.search_regex = !f.search_regex);
            },
        ))
        .child(panel_chip(
            cx,
            "history-f-case",
            "Case-sensitive",
            f.search_case_sensitive,
            |s, _| set_filter(s, |f| f.search_case_sensitive = !f.search_case_sensitive),
        ))
        .child(panel_chip(
            cx,
            "history-f-negate",
            "Negative match",
            f.search_negate,
            |s, _| {
                set_filter(s, |f| f.search_negate = !f.search_negate);
            },
        ));
    let presets_label = "Saved filters…";
    let name = h.preset_name.trim();
    let saved = group(cx)
        .child(
            ui::select("history-presets", presets_label)
                .options(h.presets.iter().map(|p| p.name.clone()))
                .open(h.open == Some(Open::Presets))
                .on_open(|s: &mut App, on| set_open(s, Open::Presets, on))
                .on_choose(a::choose_preset)
                .max_w(select_w(
                    t,
                    std::iter::once(presets_label).chain(h.presets.iter().map(|p| p.name.as_str())),
                ))
                .build(cx),
        )
        .child(
            ui::field(
                cx,
                "history-preset-name",
                "Filter name",
                h.preset_name.clone(),
            )
            .placeholder("Name")
            .on_change(|s: &mut App, _, v| s.history.preset_name = v)
            .build(cx)
            .w(control_w(t, "Filter name", false)),
        )
        .child(
            ui::button(cx, "history-preset-save", "Save", Kind::Quiet)
                .disabled(name.is_empty())
                .on_press(|s: &mut App, _| a::save_preset(s))
                .build(cx),
        )
        .child(
            ui::button(cx, "history-preset-delete", "Delete", Kind::Ghost)
                .disabled(!h.presets.iter().any(|p| p.name == name))
                .on_press(|s: &mut App, _| a::delete_preset(s))
                .build(cx),
        );
    let active = !f.describe().is_empty() || !h.httpql_draft.is_empty();
    let changed = h.filter_opened.as_ref().is_some_and(|o| o != f);
    let bulk = group(cx)
        .child(
            ui::button(cx, "history-f-show-all", "Show all", Kind::Quiet)
                .disabled(!active)
                .on_press(|s: &mut App, _| a::reset_filter(s))
                .build(cx),
        )
        .child(
            ui::button(cx, "history-f-hide-all", "Hide all", Kind::Quiet)
                .disabled(f.hide_all_mime)
                .on_press(|s: &mut App, _| set_filter(s, HistoryFilter::hide_all))
                .build(cx),
        )
        .child(
            ui::button(cx, "history-f-revert", "Revert changes", Kind::Ghost)
                .disabled(!changed)
                .on_press(|s: &mut App, _| a::revert_filter(s))
                .build(cx),
        );
    ui::popover_panel("history-filter-panel", FILTER_KEY, "Filter")
        .width(FILTER_W)
        .child(block(cx, "Show", show))
        .child(block(cx, "Status and method", status))
        .child(block(cx, "MIME type", mime))
        .child(block(cx, "Tool", tools))
        .child(block(cx, "Highlight", colors))
        .child(block(cx, "Extensions", extensions))
        .child(block(cx, "Search", search))
        .child(block(cx, "HTTPQL", httpql_block(app, cx)))
        .child(block(cx, "Saved filters", saved))
        .child(bulk)
        .on_close(|s: &mut App, _| set_panel(s, Panel::None, false))
        .build(cx)
}

/// The Table settings panel: the grid's columns.
fn columns_panel(app: &App, cx: &Cx) -> El<App> {
    let cols: Vec<ui::Column<'_>> = grid::COLS
        .iter()
        .enumerate()
        .map(|(i, c)| ui::Column {
            id: c.id,
            title: c.title,
            shown: app.history.shown[i],
        })
        .collect();
    let defaults = {
        let mut d = [false; grid::COLS.len()];
        grid::apply_columns(&mut d, &grid::default_columns());
        d
    };
    let changed = app.history.shown != defaults;
    ui::popover_panel("history-columns-panel", COLUMNS_KEY, "Table settings")
        .width(ui::space::XXL * 7.0)
        .child(ui::table_settings(
            cx,
            "history-col",
            &cols,
            |s: &mut App, _, i| a::toggle_column(s, i),
        ))
        .on_reset(changed, move |s: &mut App, _| {
            for (i, wanted) in defaults.iter().enumerate() {
                if s.history.shown[i] != *wanted {
                    a::toggle_column(s, i);
                }
            }
        })
        .on_close(|s: &mut App, _| set_panel(s, Panel::None, false))
        .build(cx)
}

/// "Purge host…": the host to purge (the selected row's by default) and Purge Host, under
/// "More".
fn purge_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let h = &app.history;
    let placeholder = h
        .selected_row()
        .map_or(PURGE_PLACEHOLDER, |r| r.record.host.as_str());
    let host = ui::field(
        cx,
        "history-purge-host",
        PURGE_PLACEHOLDER,
        h.purge_host.clone(),
    )
    .placeholder(placeholder)
    .on_change(|s: &mut App, _, v| s.history.purge_host = v)
    .on_submit(|s: &mut App, _| {
        let host = s.history.purge_host.trim().to_string();
        if !host.is_empty() {
            a::purge(s, Some(host));
        }
    })
    .build(cx)
    .w_full();
    ui::popover_panel(
        "history-purge-panel",
        &format!("{ROW_KEY}-more"),
        "Purge host",
    )
    .child(
        ui::text::body(
            t,
            "Deletes every recorded exchange of the host. It cannot be undone.",
        )
        .color(t.colors.text_muted),
    )
    .child(host)
    .child(
        row().w_full().child(weft::el().grow(1.0)).child(
            ui::button(cx, "history-purge-one", "Purge host", Kind::Danger)
                .disabled(h.total == 0 || h.purge_host.trim().is_empty())
                .on_press(|s: &mut App, _| {
                    let host = s.history.purge_host.trim().to_string();
                    a::purge(s, Some(host));
                    set_panel(s, Panel::None, false);
                })
                .build(cx),
        ),
    )
    .on_close(|s: &mut App, _| set_panel(s, Panel::None, false))
    .build(cx)
}

/// The HTTPQL reference under its chip (`FilterLanguageHelp`).
fn httpql_help(cx: &Cx) -> El<App> {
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
        .key("history-httpql-reference")
        .anchor("history-httpql-help")
        .placement(
            Placement::default()
                .side(Side::Bottom)
                .cross(Cross::End)
                .gap(ui::space::XS)
                .margin(ui::space::SM),
        )
        .on_dismiss(|s: &mut App| s.history.httpql_help = false)
        .w(HELP_W)
        .pad(tk.block)
        .radius(tk.radius.control)
        .fill(t.colors.raised)
        .border(1.0, ui::color::hairline(t))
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
pub fn overlays(app: &App, cx: &Cx) -> Vec<El<App>> {
    let mut out = Vec::new();
    if app.history.httpql_help && app.history.panel == Panel::Filter {
        out.push(httpql_help(cx));
    }
    if app.history.confirm_delete.len() > 1 {
        let n = app.history.confirm_delete.len();
        out.extend(
            AlertDialog::new(
                "history-delete-confirm",
                format!("Delete {n} items?"),
                format!(
                    "This deletes {n} recorded exchanges from this workspace. It cannot be undone."
                ),
            )
            .labels("Cancel", "Delete")
            .destructive(true)
            .on_cancel(|s: &mut App, _| s.history.confirm_delete.clear())
            .on_confirm(|s: &mut App, _| {
                let ids = std::mem::take(&mut s.history.confirm_delete);
                a::delete(s, ids);
            })
            .build(cx),
        );
    }
    if app.history.confirm_purge_all {
        out.extend(
            AlertDialog::new(
                "history-purge-confirm",
                "Purge all traffic?",
                format!(
                    "This deletes all {} recorded exchanges of this workspace. It cannot be undone.",
                    app.history.total
                ),
            )
            .labels("Cancel", "Purge All")
            .destructive(true)
            .on_cancel(|s: &mut App, _| s.history.confirm_purge_all = false)
            .on_confirm(|s: &mut App, _| {
                s.history.confirm_purge_all = false;
                a::purge(s, None);
            })
            .build(cx),
        );
    }
    out
}

//! Everything above the grid, in React's order: search and chips; the HTTPQL bar with saved
//! filters; the filter or column panel; the summary of the filter; the action row with the
//! host purge and the `shown / total` count.
//!
//! Each row is a [`ui::toolbar`]: it never wraps, and what does not fit leaves for its "More"
//! menu, least needed first. A compact pane splits the HTTPQL bar and the action row in two.

use std::rc::Rc;

use penta_core::TrafficTool;
use penta_core::store::MimeClass;
use weft::kit::{AlertDialog, MenuOption};
use weft::{
    Act, Align, Builtin, Cross, Cx, El, Placement, Side, Theme, col, overlay, row, wrap_row,
};

use super::actions::{self as a, set_filter};
use super::filter::{
    FILTER_TOOLS, MIME_CLASSES, STATIC_EXTENSIONS, WRITE_METHODS, toggle_in, tool_name,
};
use super::{Open, Panel, State, grid, snippet};
use crate::App;
use crate::panes::Pane;
use crate::theme;
use crate::ui::{self, Item, Kind, Size, Tokens};

const HTTPQL_EXAMPLE: &str =
    "method == \"POST\" and status >= 500 and resp.body matches /exception/i";
const SEARCH_PLACEHOLDER: &str = "Search URL, headers and bodies";
const PURGE_PLACEHOLDER: &str = "Host to purge (e.g. 127.0.0.1:3000)";
const PURGE_SHORT: &str = "Host to purge";
/// The least room the HTTPQL field keeps before its bar splits in two.
const HTTPQL_MIN_W: f32 = 240.0;
/// The HTTPQL reference's width.
const HELP_W: f32 = 480.0;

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

/// A chip (React's `Chip`) that leaves for "More" as a checked entry at `fold`.
fn chip<F>(cx: &Cx, key: impl Into<String>, label: &str, on: bool, fold: Option<u8>, f: F) -> Item
where
    F: Fn(&mut App, &mut Act) + Clone + 'static,
{
    let t = cx.theme();
    let press = f.clone();
    let el = ui::chip_toggle(cx, &key.into(), label, on)
        .on_change(move |s: &mut App, act, _| press(s, act))
        .build(cx);
    let item = Item::new(el, control_w(t, label, false));
    match fold {
        Some(p) => item.fold(p, MenuOption::new(label).checked(on).on_press(f)),
        None => item,
    }
}

/// A chip of a panel: it wraps with its neighbours, it does not fold.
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

/// A quiet button that leaves for "More" as an entry at `fold`.
fn action<F>(
    cx: &Cx,
    key: &str,
    label: &str,
    icon: Option<Builtin>,
    enabled: bool,
    fold: Option<u8>,
    f: F,
) -> Item
where
    F: Fn(&mut App, &mut Act) + Clone + 'static,
{
    let t = cx.theme();
    let mut b = ui::button(cx, key, label, Kind::Quiet)
        .disabled(!enabled)
        .on_press(f.clone());
    let mut entry = MenuOption::new(label).disabled(!enabled).on_press(f);
    if let Some(icon) = icon {
        b = b.icon(icon);
        entry = entry.icon(icon);
    }
    let item = Item::new(b.build(cx), control_w(t, label, icon.is_some()));
    match fold {
        Some(p) => item.fold(p, entry),
        None => item,
    }
}

fn set_open(s: &mut App, which: Open, on: bool) {
    s.history.open = if on { Some(which) } else { None };
}

/// The room a toolbar of the pane gives its items.
fn room(t: &Theme, width: f32) -> f32 {
    width - 2.0 * Tokens::of(t).inset
}

type Press = Rc<dyn Fn(&mut App, &mut Act)>;

/// A quick filter chip of the search row: the status classes, POST/PUT, Hide static, and the
/// Filter and Columns panels.
struct Quick {
    key: String,
    label: String,
    on: bool,
    fold: u8,
    press: Press,
}

fn quick_filters(h: &State) -> Vec<Quick> {
    let f = &h.filter;
    let mut out: Vec<Quick> = (2u8..=5)
        .map(|c| Quick {
            key: format!("history-chip-{c}xx"),
            label: format!("{c}xx"),
            on: f.status_classes.contains(&c),
            fold: 1,
            press: Rc::new(move |s: &mut App, _: &mut Act| {
                set_filter(s, |f| toggle_in(&mut f.status_classes, c))
            }),
        })
        .collect();
    let write_only = f.write_only();
    let hide_static = f.hides_static();
    out.push(Quick {
        key: "history-chip-write".to_string(),
        label: "POST/PUT".to_string(),
        on: write_only,
        fold: 2,
        press: Rc::new(move |s: &mut App, _: &mut Act| {
            set_filter(s, |f| {
                f.methods = if write_only {
                    Vec::new()
                } else {
                    WRITE_METHODS.map(str::to_string).to_vec()
                }
            });
        }),
    });
    out.push(Quick {
        key: "history-chip-static".to_string(),
        label: "Hide static".to_string(),
        on: hide_static,
        fold: 2,
        press: Rc::new(move |s: &mut App, _: &mut Act| {
            set_filter(s, |f| {
                f.hide_extensions = if hide_static {
                    String::new()
                } else {
                    STATIC_EXTENSIONS.to_string()
                }
            });
        }),
    });
    out.push(Quick {
        key: "history-chip-filter".to_string(),
        label: "Filter".to_string(),
        on: h.panel == Panel::Filter,
        fold: 3,
        press: Rc::new(|s: &mut App, _: &mut Act| a::toggle_panel(s, Panel::Filter)),
    });
    out.push(Quick {
        key: "history-chip-columns".to_string(),
        label: "Columns".to_string(),
        on: h.panel == Panel::Columns,
        fold: 3,
        press: Rc::new(|s: &mut App, _: &mut Act| a::toggle_panel(s, Panel::Columns)),
    });
    out
}

/// The search field, `w` wide; Escape clears it.
fn search_field(app: &App, cx: &Cx, w: f32) -> El<App> {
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
            .placeholder(SEARCH_PLACEHOLDER)
            .leading_icon(Builtin::Search)
            .clearable(true)
            .on_change(|s: &mut App, _, v| set_filter(s, |f| f.search = v))
            .build(cx)
            .w_full(),
        )
}

/// Search field and the chips.
fn search_row(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let search_w = control_w(t, SEARCH_PLACEHOLDER, true) + tk.gap;
    let mut bar = ui::toolbar("history-search-row", width)
        .start(Item::new(search_field(app, cx, search_w), search_w));
    for q in quick_filters(&app.history) {
        let press = q.press;
        bar = bar.end(chip(
            cx,
            q.key,
            &q.label,
            q.on,
            Some(q.fold),
            move |s, a| press(s, a),
        ));
    }
    bar.build(app, cx)
}

/// A compact pane's one row: the search, the "Filters" toggle with the count of filters in
/// force, the `shown / total` count, and "More" with the one-press actions.
fn compact_row(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = &app.history;
    let active = h.filter.describe().len();
    let label = if active == 0 {
        "Filters".to_string()
    } else {
        format!("Filters {active}")
    };
    let tools_w = control_w(t, &label, false);
    let tools = ui::chip_toggle(cx, "history-tools", &label, h.tools_open)
        .on_change(|s: &mut App, _, on| s.history.tools_open = on)
        .build(cx);
    let (count, count_w) = count(app, cx);
    let search_w = room(t, width) - tools_w - count_w - tk.control_h - 3.0 * tk.gap;
    let [copy, repeater, har, purge_all] = one_press_actions(app, cx);
    ui::toolbar("history-search-row", width)
        .start(Item::new(search_field(app, cx, search_w), search_w))
        .end(Item::new(tools, tools_w))
        .end(count)
        .end(copy)
        .end(repeater)
        .end(har)
        .end(purge_all)
        .build(app, cx)
}

/// What opens under a compact pane's row: the quick filters, the HTTPQL bar, the Filter or
/// Columns panel, the summary, the code format and the host purge.
pub fn tools_panel(app: &App, cx: &Cx) -> Option<El<App>> {
    let h = &app.history;
    if !h.tools_open || app.pane_size(cx, Pane::History) != Size::Compact {
        return None;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::History);
    let mut chips = group()
        .key("history-chips")
        .w_full()
        .gap(tk.gap)
        .pad_xy(tk.inset, tk.gap);
    for q in quick_filters(h) {
        let press = q.press;
        chips = chips.child(panel_chip(cx, q.key, &q.label, q.on, move |s, a| {
            press(s, a)
        }));
    }
    let mut out = col()
        .key("history-tools-panel")
        .w_full()
        .child(chips)
        .children(httpql_rows(app, cx, width, Size::Compact));
    match h.panel {
        Panel::Filter => out = out.child(filter_panel(app, cx)),
        Panel::Columns => out = out.child(columns_panel(app, cx)),
        Panel::None => {}
    }
    Some(
        out.children(summary_row(app, cx, width))
            .child(purge_row(app, cx, width)),
    )
}

/// HTTPQL bar (`FilterExpressionBar`): one row, Save and Delete leaving for "More" when the
/// field would get too little room beside them; in a compact pane the field over the saved
/// filters.
fn httpql_rows(app: &App, cx: &Cx, width: f32, size: Size) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = &app.history;
    let help = chip(
        cx,
        "history-httpql-help",
        "HTTPQL",
        h.httpql_help,
        None,
        |s, _| {
            s.history.httpql_help = !s.history.httpql_help;
        },
    );
    let help_w = control_w(t, "HTTPQL", false);
    let clear = (!h.httpql_draft.is_empty() || !h.filter.expression.is_empty()).then(|| {
        Item::new(
            ui::icon_button(
                cx,
                "history-httpql-clear",
                "Clear filter expression",
                Builtin::Close,
            )
            .on_press(|s: &mut App, _| a::apply_expression(s, ""))
            .build(cx),
            tk.control_h,
        )
    });
    let clear_w = clear.as_ref().map_or(0.0, |_| tk.control_h + tk.gap);

    let saved_label = "Saved filters…";
    let saved_w = select_w(
        t,
        std::iter::once(saved_label).chain(h.expressions.iter().map(|e| e.name.as_str())),
    );
    let saved = ui::select("history-httpql-saved", saved_label)
        .options(h.expressions.iter().map(|e| e.name.clone()))
        .open(h.open == Some(Open::Expressions))
        .on_open(|s: &mut App, on| set_open(s, Open::Expressions, on))
        .on_choose(a::choose_expression)
        .max_w(saved_w)
        .build(cx);
    let name_w = control_w(t, "Filter name", false);
    let name_field = ui::field(
        cx,
        "history-httpql-name",
        "Saved filter name",
        h.expression_name.clone(),
    )
    .placeholder("Filter name")
    .on_change(|s: &mut App, _, v| s.history.expression_name = v)
    .build(cx)
    .w(name_w);
    let name = h.expression_name.trim();
    let can_save = !name.is_empty() && !h.httpql_draft.trim().is_empty();
    let can_delete = h.expressions.iter().any(|e| e.name == name);
    let save = action(
        cx,
        "history-httpql-save",
        "Save",
        None,
        can_save,
        Some(2),
        |s, _| {
            a::save_expression(s);
        },
    );
    let delete = action(
        cx,
        "history-httpql-delete",
        "Delete",
        None,
        can_delete,
        Some(1),
        |s, _| {
            a::delete_expression(s);
        },
    );
    let tail_w = saved_w + name_w + control_w(t, "Save", false) + control_w(t, "Delete", false);

    let room = room(t, width);
    let single = room - help_w - clear_w - tail_w - 5.0 * tk.gap;
    let two_rows = size == Size::Compact;
    let field_w = if two_rows {
        room - help_w - clear_w - tk.gap
    } else if single >= HTTPQL_MIN_W {
        single
    } else {
        // Save and Delete go to "More": the field takes their room.
        room - help_w - clear_w - saved_w - name_w - tk.control_h - 4.0 * tk.gap
    };
    let example = format!("HTTPQL: {HTTPQL_EXAMPLE}");
    let placeholder = if control_w(t, &example, false) <= field_w {
        example
    } else {
        "HTTPQL".to_string()
    };
    let field = row()
        .w(field_w)
        .on_key(|s: &mut App, ev| {
            if ev.key == "Escape" {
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
            .placeholder(placeholder)
            .invalid(h.httpql_error.is_some())
            .on_change(|s: &mut App, _, v| s.history.httpql_draft = v)
            .on_submit(|s: &mut App, _| {
                let draft = s.history.httpql_draft.clone();
                a::apply_expression(s, &draft);
            })
            .build(cx)
            .w_full(),
        );
    let mut first = ui::toolbar("history-httpql-row", width)
        .start(help)
        .start(Item::new(field, field_w));
    if let Some(clear) = clear {
        first = first.start(clear);
    }
    let saved = Item::new(saved, saved_w);
    let name_field = Item::new(name_field, name_w);
    let mut out = if two_rows {
        vec![
            first.build(app, cx),
            ui::toolbar("history-httpql-saved-row", width)
                .start(saved)
                .start(name_field)
                .start(save)
                .start(delete)
                .build(app, cx),
        ]
    } else {
        vec![
            first
                .end(saved)
                .end(name_field)
                .end(save)
                .end(delete)
                .build(app, cx),
        ]
    };
    if let Some(e) = &h.httpql_error {
        out.push(
            row()
                .w_full()
                .pad_edges(weft::Edges {
                    top: 0.0,
                    right: tk.inset,
                    bottom: tk.gap,
                    left: tk.inset,
                })
                .child(
                    ui::text::caption(t, e.clone())
                        .key("history-httpql-error")
                        .color(t.colors.danger)
                        .tooltip(e.clone())
                        .w(0.0)
                        .grow(1.0),
                ),
        );
    }
    out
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
                .cross(Cross::Start)
                .gap(ui::space::XS),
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
                    "= ~ field:value (contains for text, equals for numbers) · == != (whole value) · < <= > >= · contains startswith endswith matches",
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

fn mime_name(m: MimeClass) -> &'static str {
    m.as_db_str()
}

/// A line of a panel: chips and fields that wrap at the gap.
fn group() -> El<App> {
    wrap_row().align(Align::Center)
}

/// The advanced filter (`panel === "filter"`).
fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = &app.history;
    let f = &h.filter;
    let group = || group().gap(tk.gap);
    let flags = group()
        .child(panel_chip(
            cx,
            "history-f-scope",
            "In-scope only",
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
            "history-f-params",
            "Only with parameters",
            f.only_with_params,
            |s, _| {
                set_filter(s, |f| f.only_with_params = !f.only_with_params);
            },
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
    let mut classes = group().child(ui::text::label(t, "Status"));
    for c in 1u8..=5 {
        classes = classes.child(panel_chip(
            cx,
            format!("history-f-{c}xx"),
            &format!("{c}xx"),
            f.status_classes.contains(&c),
            move |s, _| set_filter(s, |f| toggle_in(&mut f.status_classes, c)),
        ));
    }
    classes = classes.child(ui::text::label(t, "MIME type"));
    for m in MIME_CLASSES {
        classes = classes.child(panel_chip(
            cx,
            format!("history-f-mime-{}", mime_name(m)),
            mime_name(m),
            f.mime_classes.contains(&m),
            move |s, _| set_filter(s, |f| toggle_in(&mut f.mime_classes, m)),
        ));
    }
    let mut tools = group().child(ui::text::label(t, "Tool"));
    for tool in FILTER_TOOLS {
        tools = tools.child(panel_chip(
            cx,
            format!("history-f-tool-{}", tool_name(tool)),
            tool_name(tool),
            f.tools.contains(&tool),
            move |s, _| set_filter(s, |f| toggle_in::<TrafficTool>(&mut f.tools, tool)),
        ));
    }
    tools = tools.child(ui::text::label(t, "Color"));
    for name in theme::HIGHLIGHTS {
        let mut title = name.to_string();
        if let Some(first) = title.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        tools = tools.child(panel_chip(
            cx,
            format!("history-f-color-{name}"),
            &title,
            f.colors.iter().any(|c| c == name),
            move |s, _| set_filter(s, |f| toggle_in(&mut f.colors, name.to_string())),
        ));
    }
    let show_ph = "Show only extensions: html, php";
    let hide_ph = "Hide extensions: png, css";
    let text_row = group()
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
            |s, _| {
                set_filter(s, |f| f.search_case_sensitive = !f.search_case_sensitive);
            },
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
    let button = |key: &str, label: &str, enabled: bool, f: fn(&mut App)| {
        ui::button(cx, key, label, Kind::Quiet)
            .disabled(!enabled)
            .on_press(move |s: &mut App, _| f(s))
            .build(cx)
    };
    let saved_row = group()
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
            .placeholder("Filter name")
            .on_change(|s: &mut App, _, v| s.history.preset_name = v)
            .build(cx)
            .w(control_w(t, "Filter name", false)),
        )
        .child(button(
            "history-preset-save",
            "Save filter",
            !name.is_empty(),
            |s| {
                a::save_preset(s);
            },
        ))
        .child(button(
            "history-preset-delete",
            "Delete filter",
            h.presets.iter().any(|p| p.name == name),
            a::delete_preset,
        ))
        .child(button(
            "history-preset-reset",
            "Reset filter",
            !f.describe().is_empty(),
            a::reset_filter,
        ));
    col()
        .key("history-filter-panel")
        .w_full()
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap)
        .child(flags)
        .child(classes)
        .child(tools)
        .child(text_row)
        .child(saved_row)
}

/// The column chooser (`panel === "columns"`).
fn columns_panel(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let mut out = group()
        .key("history-columns-panel")
        .w_full()
        .gap(tk.gap)
        .pad_xy(tk.inset, tk.gap);
    for (i, c) in grid::COLS.iter().enumerate() {
        out = out.child(panel_chip(
            cx,
            format!("history-col-{}", c.id),
            c.title,
            app.history.shown[i],
            move |s, _| a::toggle_column(s, i),
        ));
    }
    out
}

/// "Filter: a · b  Reset filter" while the filter differs from the default.
fn summary_row(app: &App, cx: &Cx, width: f32) -> Option<El<App>> {
    let parts = app.history.filter.describe();
    if parts.is_empty() {
        return None;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let words = parts.join(" · ");
    let label_w = ui::text_w(tk.text.label.size, "Filter:");
    let reset_w = control_w(t, "Reset filter", false);
    let text_w = (room(t, width) - label_w - reset_w - 2.0 * tk.gap).max(0.0);
    Some(
        ui::toolbar("history-filter-summary", width)
            .start(Item::new(ui::text::label(t, "Filter:"), label_w))
            .start(Item::new(
                ui::text::data(t, words.clone())
                    .key("history-filter-summary-text")
                    .tooltip(words)
                    .w(text_w),
                text_w,
            ))
            .end(Item::new(
                ui::button(cx, "history-filter-reset", "Reset filter", Kind::Ghost)
                    .on_press(|s: &mut App, _| a::reset_filter(s))
                    .build(cx),
                reset_w,
            ))
            .build(app, cx),
    )
}

/// The `shown / total` count and its width.
fn count(app: &App, cx: &Cx) -> (Item, f32) {
    let t = cx.theme();
    let h = &app.history;
    let words = format!("{} / {}", h.rows.len(), h.total);
    let w = ui::data_w(Tokens::of(t).text.label.size, &words);
    let el = ui::text::figure(t, words)
        .key("history-count")
        .color(t.colors.text_muted);
    (Item::new(el, w), w)
}

/// Copy Code, Repeater, HAR and Purge All, each leaving for "More" as the row narrows.
fn one_press_actions(app: &App, cx: &Cx) -> [Item; 4] {
    let h = &app.history;
    let selected = h.selected().is_some();
    let total = h.total;
    [
        action(
            cx,
            "history-copy-code",
            "Copy Code",
            Some(Builtin::Copy),
            selected,
            Some(4),
            a::copy_code,
        ),
        action(
            cx,
            "history-to-repeater",
            "Repeater",
            Some(Builtin::ArrowUpRight),
            selected,
            Some(3),
            |s, act| {
                let id = s.history.selected();
                a::send_to_repeater(s, act, id);
            },
        ),
        action(
            cx,
            "history-har",
            "HAR",
            Some(Builtin::Download),
            total > 0,
            Some(2),
            |s, _| a::export_har(s),
        ),
        action(
            cx,
            "history-purge-all",
            "Purge All",
            Some(Builtin::Trash),
            total > 0,
            Some(1),
            |s, _| s.history.confirm_purge_all = true,
        ),
    ]
}

/// The code format select, the host to purge and Purge Host.
fn purge_items(app: &App, cx: &Cx, size: Size) -> [Item; 3] {
    let t = cx.theme();
    let h = &app.history;
    let names = snippet::LANGS.map(|(_, name)| name);
    let lang_w = select_w(t, std::iter::once("Code").chain(names));
    let lang = ui::select("history-code-lang", "Code")
        .options(names)
        .selected(Some(h.snippet_lang))
        .open(h.open == Some(Open::Lang))
        .on_open(|s: &mut App, on| set_open(s, Open::Lang, on))
        .on_choose(|s: &mut App, i| s.history.snippet_lang = i)
        .max_w(lang_w)
        .build(cx);
    // The full hint where it fits; a selected row's host stands in for it, as in React.
    let host_w = if size == Size::Wide {
        control_w(t, PURGE_PLACEHOLDER, false)
    } else {
        control_w(t, PURGE_SHORT, false)
    };
    let wanted = h
        .selected_row()
        .map_or(PURGE_PLACEHOLDER, |r| r.record.host.as_str());
    let placeholder = if control_w(t, wanted, false) <= host_w {
        wanted
    } else {
        PURGE_SHORT
    };
    let host = ui::field(
        cx,
        "history-purge-host",
        PURGE_PLACEHOLDER,
        h.purge_host.clone(),
    )
    .placeholder(placeholder)
    .on_change(|s: &mut App, _, v| s.history.purge_host = v)
    .build(cx)
    .tooltip(PURGE_PLACEHOLDER)
    .w(host_w);
    let purge_one = action(
        cx,
        "history-purge-one",
        "Purge Host",
        Some(Builtin::Trash),
        h.total > 0 && !h.purge_host.trim().is_empty(),
        Some(5),
        |s, _| {
            let host = s.history.purge_host.trim().to_string();
            a::purge(s, Some(host));
        },
    );
    [Item::new(lang, lang_w), Item::new(host, host_w), purge_one]
}

/// A compact pane's panel row: code format, host to purge, Purge Host.
fn purge_row(app: &App, cx: &Cx, width: f32) -> El<App> {
    let [lang, host, purge_one] = purge_items(app, cx, Size::Compact);
    ui::toolbar("history-action-row", width)
        .start(lang)
        .start(host)
        .start(purge_one)
        .build(app, cx)
}

/// Code format, Copy Code, Repeater, HAR, then the host purge and the count.
fn action_row(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let [lang, host, purge_one] = purge_items(app, cx, size);
    let [copy, repeater, har, purge_all] = one_press_actions(app, cx);
    ui::toolbar("history-action-row", width)
        .start(lang)
        .start(copy)
        .start(repeater)
        .start(har)
        .start(host)
        .start(purge_one)
        .start(purge_all)
        .end(count(app, cx).0)
        .build(app, cx)
}

/// The rows above the grid: three in a wide or regular pane (search and chips, HTTPQL, the
/// actions), one in a compact pane, whose panel ([`tools_panel`]) holds the rest.
pub fn view(app: &App, cx: &Cx) -> El<App> {
    let h = &app.history;
    let width = app.pane_width(cx, Pane::History);
    let size = app.pane_size(cx, Pane::History);
    let out = col().key("history-toolbar").w_full();
    if size == Size::Compact {
        return out.shrink(0.0).child(compact_row(app, cx, width));
    }
    // Only an open Filter or Columns panel gives up height: it scrolls rather than squeeze
    // the grid and the detail under their least.
    let mut out = out
        .shrink(1.0)
        .min_h(0.0)
        .child(search_row(app, cx, width).shrink(0.0))
        .children(
            httpql_rows(app, cx, width, size)
                .into_iter()
                .map(|r| r.shrink(0.0)),
        );
    let panel = match h.panel {
        Panel::Filter => Some(filter_panel(app, cx)),
        Panel::Columns => Some(columns_panel(app, cx)),
        Panel::None => None,
    };
    if let Some(panel) = panel {
        out = out.child(panel.shrink(1.0).min_h(0.0).scroll_y());
    }
    out.children(summary_row(app, cx, width).map(|r| r.shrink(0.0)))
        .child(action_row(app, cx, width, size).shrink(0.0))
}

/// The HTTPQL reference and the Purge All confirmation, when open.
pub fn overlays(app: &App, cx: &Cx) -> Vec<El<App>> {
    let mut out = Vec::new();
    if app.history.httpql_help {
        out.push(httpql_help(cx));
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

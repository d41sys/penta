//! The Filter panel: a form of label and controls, the label in a fixed column on the left (over
//! its controls in a narrow panel). On/off options that stand alone are checkboxes; sets (status
//! classes, MIME types, tools, colours) are chips on a grid of equal columns, selected ones
//! filled and every one outlined.

use penta_core::TrafficTool;
use weft::{Align, Cx, El, col};

use super::Panel;
use super::actions::{self as a, set_filter};
use super::filter::{
    FILTER_TOOLS, HistoryFilter, MIME_CLASSES, STATIC_EXTENSIONS, WRITE_METHODS, mime_label,
    toggle_in, tool_name,
};
use super::toolbar::{FILTER_KEY, FILTER_W, control_w, httpql_block, preset_row, set_panel};
use crate::App;
use crate::panes::Pane;
use crate::panes::filter_form::{
    self as form, Form, check_w, checks, chip_w, chips, grid, line, sentence,
};
use crate::theme;
use crate::ui::{self, Kind, Tokens, space};

/// A checkbox of the form that changes the filter.
fn check(
    cx: &Cx,
    key: &str,
    label: &str,
    on: bool,
    f: impl Fn(&mut HistoryFilter) + 'static,
) -> El<App> {
    form::check(cx, key, label, on, move |s| set_filter(s, &f))
}

/// A chip of a set that changes the filter.
fn chip(
    cx: &Cx,
    key: String,
    label: &str,
    swatch: Option<weft::Color>,
    on: bool,
    f: impl Fn(&mut HistoryFilter) + 'static,
) -> El<App> {
    form::chip(cx, key, label, swatch, on, move |s| set_filter(s, &f))
}

/// The Filter panel: what the quick chips set and the rest of the filter.
pub fn build(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = &app.history;
    let f = &h.filter;
    let panel_w = FILTER_W.min(app.pane_width(cx, Pane::History));
    let form = Form::of(cx, panel_w);

    // Show: five independent options, one to a line.
    let show = checks(
        cx,
        form,
        vec![
            (
                check(
                    cx,
                    "history-f-scope",
                    "In scope only",
                    f.in_scope_only,
                    |f| f.in_scope_only = !f.in_scope_only,
                ),
                0.0,
            ),
            (
                check(
                    cx,
                    "history-f-response",
                    "Hide items without response",
                    f.hide_without_response,
                    |f| f.hide_without_response = !f.hide_without_response,
                ),
                0.0,
            ),
            (
                check(cx, "history-f-404", "Hide 404s", f.hide_not_found, |f| {
                    f.hide_not_found = !f.hide_not_found
                }),
                0.0,
            ),
            (
                check(
                    cx,
                    "history-f-params",
                    "Only with parameters",
                    f.only_with_params,
                    |f| f.only_with_params = !f.only_with_params,
                ),
                0.0,
            ),
            (
                check(cx, "history-f-note", "Only with notes", f.has_note, |f| {
                    f.has_note = !f.has_note
                }),
                0.0,
            ),
        ],
        1,
    );

    let status = chips(
        cx,
        form,
        (1u8..=5)
            .map(|c| {
                let label = format!("{c}xx");
                (
                    chip(
                        cx,
                        format!("history-f-{c}xx"),
                        &label,
                        None,
                        f.status_classes.contains(&c),
                        move |f| toggle_in(&mut f.status_classes, c),
                    ),
                    chip_w(cx, &label, false),
                )
            })
            .collect(),
    );

    let write_only = f.write_only();
    let write_label = format!("Only {}", WRITE_METHODS.join(", "));
    let method = checks(
        cx,
        form,
        vec![(
            check(cx, "history-f-write", &write_label, write_only, move |f| {
                f.methods = if write_only {
                    Vec::new()
                } else {
                    WRITE_METHODS.map(str::to_string).to_vec()
                }
            }),
            0.0,
        )],
        1,
    );

    let mime = chips(
        cx,
        form,
        MIME_CLASSES
            .into_iter()
            .map(|m| {
                let label = mime_label(m);
                (
                    chip(
                        cx,
                        format!("history-f-mime-{}", m.as_db_str()),
                        label,
                        None,
                        f.mime_shown(m),
                        move |f| f.toggle_mime(m),
                    ),
                    chip_w(cx, label, false),
                )
            })
            .collect(),
    );
    let mime = col()
        .w_full()
        .gap(tk.gap)
        .align(Align::Start)
        .child(mime)
        .child(
            ui::button(cx, "history-f-hide-all", "Hide all", Kind::Ghost)
                .disabled(f.hide_all_mime)
                .on_press(|s: &mut App, _| set_filter(s, HistoryFilter::hide_all))
                .build(cx),
        );

    let tools = chips(
        cx,
        form,
        FILTER_TOOLS
            .into_iter()
            .map(|tool| {
                let label = sentence(tool_name(tool));
                (
                    chip(
                        cx,
                        format!("history-f-tool-{}", tool_name(tool)),
                        &label,
                        None,
                        f.tools.contains(&tool),
                        move |f| toggle_in::<TrafficTool>(&mut f.tools, tool),
                    ),
                    chip_w(cx, &label, false),
                )
            })
            .collect(),
    );

    let colors = chips(
        cx,
        form,
        theme::HIGHLIGHTS
            .into_iter()
            .map(|name| {
                let label = sentence(name);
                (
                    chip(
                        cx,
                        format!("history-f-color-{name}"),
                        &label,
                        theme::highlight_color(t, name),
                        f.colors.iter().any(|c| c == name),
                        move |f| toggle_in(&mut f.colors, name.to_string()),
                    ),
                    chip_w(cx, &label, true),
                )
            })
            .collect(),
    );

    let hide_static = f.hides_static();
    let field = |key: &str,
                 label: &str,
                 placeholder: &str,
                 value: &str,
                 set: fn(&mut HistoryFilter, String)| {
        ui::form::field(
            cx,
            &format!("{key}-field"),
            label,
            ui::field(cx, key, &format!("{label} extensions"), value)
                .placeholder(placeholder)
                .on_change(move |s: &mut App, _, v| set_filter(s, |f| set(f, v)))
                .build(cx)
                .w_full(),
        )
        .w_full()
    };
    let extensions = col()
        .w_full()
        .gap(tk.gap)
        .child(grid(
            cx,
            form.w,
            control_w(t, "Show only", false) + 2.0 * tk.inset,
            tk.gap,
            vec![
                field(
                    "history-f-show",
                    "Show only",
                    "html, php",
                    &f.show_extensions,
                    |f, v| f.show_extensions = v,
                ),
                field(
                    "history-f-hide",
                    "Hide",
                    "png, css",
                    &f.hide_extensions,
                    |f, v| f.hide_extensions = v,
                ),
            ],
        ))
        .child(check(
            cx,
            "history-f-static",
            "Hide static files",
            hide_static,
            move |f| {
                f.hide_extensions = if hide_static {
                    String::new()
                } else {
                    STATIC_EXTENSIONS.to_string()
                }
            },
        ));

    let search_opts = [
        ("history-f-regex", "Regex", f.search_regex),
        ("history-f-case", "Case-sensitive", f.search_case_sensitive),
        ("history-f-negate", "Negative match", f.search_negate),
    ];
    let search = checks(
        cx,
        form,
        search_opts
            .into_iter()
            .map(|(key, label, on)| {
                let toggle: fn(&mut HistoryFilter) = match key {
                    "history-f-regex" => |f| f.search_regex = !f.search_regex,
                    "history-f-case" => |f| f.search_case_sensitive = !f.search_case_sensitive,
                    _ => |f| f.search_negate = !f.search_negate,
                };
                (check(cx, key, label, on, toggle), check_w(cx, label))
            })
            .collect(),
        3,
    );

    let active = f.describe().len() + usize::from(!h.httpql_draft.is_empty());
    let count = match active {
        0 => "No filters active".to_string(),
        1 => "1 filter active".to_string(),
        n => format!("{n} filters active"),
    };
    let changed = h.filter_opened.as_ref().is_some_and(|o| o != f);
    let group = |rows: Vec<El<App>>| col().w_full().gap(tk.block).children(rows);

    ui::popover_panel("history-filter-panel", FILTER_KEY, "Filter")
        .width(panel_w)
        .child(
            col()
                .w_full()
                .gap(space::XL)
                .child(group(vec![line(
                    cx,
                    form,
                    "history-f-row-show",
                    "Show",
                    show,
                )]))
                .child(group(vec![
                    line(cx, form, "history-f-row-status", "Status", status),
                    line(cx, form, "history-f-row-method", "Method", method),
                    line(cx, form, "history-f-row-mime", "MIME type", mime),
                    line(cx, form, "history-f-row-tool", "Tool", tools),
                    line(cx, form, "history-f-row-color", "Highlight", colors),
                ]))
                .child(group(vec![
                    line(cx, form, "history-f-row-ext", "Extensions", extensions),
                    line(cx, form, "history-f-row-search", "Search", search),
                ]))
                .child(group(vec![
                    line(
                        cx,
                        form,
                        "history-f-row-httpql",
                        "HTTPQL",
                        httpql_block(app, cx),
                    ),
                    line(
                        cx,
                        form,
                        "history-f-row-saved",
                        "Saved filters",
                        preset_row(app, cx),
                    ),
                ])),
        )
        .foot(
            ui::text::body(t, count)
                .key("history-f-count")
                .color(t.colors.text_muted),
        )
        .foot(
            ui::button(cx, "history-f-show-all", "Clear all", Kind::Ghost)
                .disabled(active == 0)
                .on_press(|s: &mut App, _| a::reset_filter(s))
                .build(cx),
        )
        .foot(
            ui::button(cx, "history-f-revert", "Revert", Kind::Ghost)
                .disabled(!changed)
                .on_press(|s: &mut App, _| a::revert_filter(s))
                .build(cx),
        )
        .on_close(|s: &mut App, _| set_panel(s, Panel::None, false))
        .build(cx)
}

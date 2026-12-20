//! The Filter panel: a form of label and controls, the label in a fixed column on the left (over
//! its controls in a narrow panel). On/off options that stand alone are checkboxes; sets (status
//! classes, MIME types, tools, colours) are chips on a grid of equal columns, selected ones
//! filled and every one outlined.

use domain::TrafficTool;
use weft::{Align, Cx, El, col};

use super::actions::{self as a, set_filter};
use super::filter::{
    FILTER_TOOLS, HistoryFilter, MIME_CLASSES, STATIC_EXTENSIONS, WRITE_METHODS, mime_label,
    toggle_in, tool_name,
};
use super::toolbar::{FILTER_W, control_w, httpql_block, preset_row, set_panel};
use super::{Log, Panel};
use crate::App;
use crate::panes::filter_form::{self as form, Form, check_w, checks, chip_w, chips, grid, line};
use ui::theme;
use ui::{self, Kind, Tokens, space};

/// A checkbox of the form that changes the filter.
fn check(
    cx: &Cx,
    log: Log,
    key: &str,
    label: &str,
    on: bool,
    f: impl Fn(&mut HistoryFilter) + 'static,
) -> El<App> {
    form::check(cx, key, label, on, move |s| set_filter(s, log, &f))
}

/// A chip of a set that changes the filter.
fn chip(
    cx: &Cx,
    log: Log,
    key: String,
    label: &str,
    swatch: Option<weft::Color>,
    on: bool,
    f: impl Fn(&mut HistoryFilter) + 'static,
) -> El<App> {
    form::chip(cx, key, label, swatch, on, move |s| set_filter(s, log, &f))
}

/// The Filter panel: what the quick chips set and the rest of the filter.
pub fn build(app: &App, cx: &Cx, log: Log) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = log.of(app);
    let f = &h.filter;
    let panel_w = FILTER_W
        .min(app.pane_width(cx, log.pane()))
        .min(cx.size().0 - 2.0 * space::LG);
    let form = Form::of(cx, panel_w);

    // Show: five independent options, one to a line.
    let show = checks(
        cx,
        form,
        vec![
            (
                check(
                    cx,
                    log,
                    &log.key("f-scope"),
                    "In scope only",
                    f.in_scope_only,
                    |f| f.in_scope_only = !f.in_scope_only,
                ),
                0.0,
            ),
            (
                check(
                    cx,
                    log,
                    &log.key("f-response"),
                    "Hide items without response",
                    f.hide_without_response,
                    |f| f.hide_without_response = !f.hide_without_response,
                ),
                0.0,
            ),
            (
                check(
                    cx,
                    log,
                    &log.key("f-404"),
                    "Hide 404s",
                    f.hide_not_found,
                    |f| f.hide_not_found = !f.hide_not_found,
                ),
                0.0,
            ),
            (
                check(
                    cx,
                    log,
                    &log.key("f-params"),
                    "Only with parameters",
                    f.only_with_params,
                    |f| f.only_with_params = !f.only_with_params,
                ),
                0.0,
            ),
            (
                check(
                    cx,
                    log,
                    &log.key("f-note"),
                    "Only with notes",
                    f.has_note,
                    |f| f.has_note = !f.has_note,
                ),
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
                        log,
                        log.key(&format!("f-{c}xx")),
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
            check(
                cx,
                log,
                &log.key("f-write"),
                &write_label,
                write_only,
                move |f| {
                    f.methods = if write_only {
                        Vec::new()
                    } else {
                        WRITE_METHODS.map(str::to_string).to_vec()
                    }
                },
            ),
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
                        log,
                        log.key(&format!("f-mime-{}", m.as_db_str())),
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
            ui::button(cx, &log.key("f-hide-all"), "Hide all", Kind::Ghost)
                .disabled(f.hide_all_mime)
                .on_press(move |s: &mut App, _| set_filter(s, log, HistoryFilter::hide_all))
                .build(cx),
        );

    let tools = chips(
        cx,
        form,
        FILTER_TOOLS
            .into_iter()
            .map(|tool| {
                let label = ui::text::capitalize(tool_name(tool));
                (
                    chip(
                        cx,
                        log,
                        log.key(&format!("f-tool-{}", tool_name(tool))),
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
                let label = ui::text::capitalize(name);
                (
                    chip(
                        cx,
                        log,
                        log.key(&format!("f-color-{name}")),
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
                .on_change(move |s: &mut App, _, v| set_filter(s, log, |f| set(f, v)))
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
                    &log.key("f-show"),
                    "Show only",
                    "html, php",
                    &f.show_extensions,
                    |f, v| f.show_extensions = v,
                ),
                field(
                    &log.key("f-hide"),
                    "Hide",
                    "png, css",
                    &f.hide_extensions,
                    |f, v| f.hide_extensions = v,
                ),
            ],
        ))
        .child(check(
            cx,
            log,
            &log.key("f-static"),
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

    type Toggle = fn(&mut HistoryFilter);
    let search_opts: [(&str, &str, bool, Toggle); 3] = [
        ("f-regex", "Regex", f.search_regex, |f| {
            f.search_regex = !f.search_regex
        }),
        ("f-case", "Case-sensitive", f.search_case_sensitive, |f| {
            f.search_case_sensitive = !f.search_case_sensitive
        }),
        ("f-negate", "Negative match", f.search_negate, |f| {
            f.search_negate = !f.search_negate
        }),
    ];
    let search = checks(
        cx,
        form,
        search_opts
            .into_iter()
            .map(|(key, label, on, toggle)| {
                (
                    check(cx, log, &log.key(key), label, on, toggle),
                    check_w(cx, label),
                )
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

    // Filters apply as they are set, so the footer group's one primary is Done (the panel puts
    // it last). Clear all and Revert are plain: neither is the main action, and Clear all
    // never becomes the primary.
    ui::popover_panel(&log.key("filter-panel"), &log.key("chip-filter"), "Filter")
        .width(panel_w)
        .child(
            col()
                .w_full()
                .gap(space::XL)
                .child(group(vec![line(
                    cx,
                    form,
                    &log.key("f-row-show"),
                    "Show",
                    show,
                )]))
                .child(group(vec![
                    line(cx, form, &log.key("f-row-status"), "Status", status),
                    line(cx, form, &log.key("f-row-method"), "Method", method),
                    line(cx, form, &log.key("f-row-mime"), "MIME type", mime),
                    line(cx, form, &log.key("f-row-tool"), "Tool", tools),
                    line(cx, form, &log.key("f-row-color"), "Highlight", colors),
                ]))
                .child(group(vec![
                    line(cx, form, &log.key("f-row-ext"), "Extensions", extensions),
                    line(cx, form, &log.key("f-row-search"), "Search", search),
                ]))
                .child(group(vec![
                    line(
                        cx,
                        form,
                        &log.key("f-row-httpql"),
                        "HTTPQL",
                        httpql_block(app, cx, log, panel_w),
                    ),
                    line(
                        cx,
                        form,
                        &log.key("f-row-saved"),
                        "Saved filters",
                        preset_row(app, cx, log),
                    ),
                ])),
        )
        .foot(
            ui::text::body(t, count)
                .key(log.key("f-count"))
                .color(t.colors.text_muted),
        )
        .foot(ui::controls(
            cx,
            [
                ui::button(cx, &log.key("f-show-all"), "Clear all", Kind::Ghost)
                    .disabled(active == 0)
                    .on_press(move |s: &mut App, _| a::reset_filter(s, log))
                    .build(cx),
                ui::button(cx, &log.key("f-revert"), "Revert", Kind::Ghost)
                    .disabled(!changed)
                    .on_press(move |s: &mut App, _| a::revert_filter(s, log))
                    .build(cx),
            ],
        ))
        .on_close(move |s: &mut App, _| set_panel(s, log, Panel::None, false))
        .build(cx)
}

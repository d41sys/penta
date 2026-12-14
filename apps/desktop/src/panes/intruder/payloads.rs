//! Payloads and Settings sections of Intruder, each one toolbar over form sections.
//!
//! Payloads: the payload set (1..N by mode and markers), its type (a built-in preset from
//! `penta_proxy::builtin_intruder_presets()` or a typed list), list editing and processing.
//! Settings: the request engine (`ResourcePool`, request cap, baseline) and Grep match and
//! extract (`GrepSettings`).

use penta_proxy::{ExtractRule, MAX_INTRUDER_CONCURRENCY, MAX_INTRUDER_REQUESTS};
use weft::kit::{Checkbox, MenuOption};
use weft::{Builtin, Cx, El, col, el, row};

use super::{attack_items, parse_throttle_list, plan_summary, recompute_preview};
use crate::App;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, space, text_w};

/// A number field's width: room for six digits.
const NUMBER_W: f32 = 96.0;
/// A text field's width in a settings row.
const TEXT_W: f32 = 240.0;
/// The payload list well's height.
const LIST_ROWS: f32 = 6.0;

fn clamp_usize(raw: &str, min: usize, max: usize, fallback: usize) -> usize {
    raw.trim()
        .parse::<usize>()
        .map_or(fallback, |n| n.clamp(min, max))
}

fn clamp_u64(raw: &str, min: u64, max: u64, fallback: u64) -> u64 {
    raw.trim()
        .parse::<u64>()
        .map_or(fallback, |n| n.clamp(min, max))
}

fn clamp_u8(raw: &str, min: u8, max: u8, fallback: u8) -> u8 {
    raw.trim()
        .parse::<u8>()
        .map_or(fallback, |n| n.clamp(min, max))
}

/// The payload set being edited, clamped to the sets there are.
fn active_set(app: &App) -> usize {
    app.intruder
        .active_set
        .min(app.intruder.payload_sets.len().saturating_sub(1))
}

fn edit_active(app: &mut App, f: impl FnOnce(&mut String)) {
    let at = active_set(app);
    if let Some(set) = app.intruder.payload_sets.get_mut(at) {
        f(&mut set.items_text);
    }
    recompute_preview(app);
}

fn load_preset(app: &mut App, append: bool) {
    let idx = app.intruder.selected_preset;
    let Some((_, values)) = app.intruder.presets.get(idx).cloned() else {
        return;
    };
    edit_active(app, |items| {
        let joined = values.join("\n");
        if append && !items.trim().is_empty() {
            items.push('\n');
            items.push_str(&joined);
        } else {
            *items = joined;
        }
    });
}

fn dedupe_active_set(app: &mut App) {
    edit_active(app, |items| {
        let mut seen = std::collections::HashSet::new();
        let kept: Vec<&str> = items
            .lines()
            .filter(|l| !l.is_empty())
            .filter(|l| seen.insert(*l))
            .collect();
        *items = kept.join("\n");
    });
}

/// `items` with `payload` as a new last line.
fn appended(items: &str, payload: &str) -> String {
    let kept = items.trim_end_matches('\n');
    if kept.is_empty() {
        payload.to_string()
    } else {
        format!("{kept}\n{payload}")
    }
}

/// Append the Add field's payload to the set and empty the field.
fn add_payload(app: &mut App) {
    let payload = std::mem::take(&mut app.intruder.add_payload);
    if payload.is_empty() {
        return;
    }
    edit_active(app, |items| *items = appended(items, &payload));
}

/// A section's toolbar: `start`, then the plan and the attack's controls at the end.
fn bar(app: &App, cx: &Cx, key: &str, width: f32, start: Vec<Item>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let summary = plan_summary(&app.intruder);
    let mut tb = ui::toolbar(key, width);
    for item in start {
        tb = tb.start(item);
    }
    tb = tb.end(
        Item::new(
            ui::text::label(t, summary.clone())
                .key(format!("{key}-summary"))
                .label(summary.clone()),
            text_w(tk.text.label.size, &summary),
        )
        .fold(1, MenuOption::new(summary).disabled(true)),
    );
    for item in attack_items(app, cx).0 {
        tb = tb.end(item);
    }
    tb.build(app, cx)
}

/// A page of form sections under a toolbar, scrolling.
fn page(cx: &Cx, key: &str, toolbar: El<App>, sections: Vec<El<App>>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .w_full()
        .h_full()
        .child(toolbar)
        .child(ui::divider(t))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
                .pad_xy(tk.inset, space::LG)
                .child(form::sections(&format!("{key}-sections"), sections)),
        )
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;

    let set_count = s.set_count();
    let active = s.active_set.min(set_count.saturating_sub(1));
    let set_labels: Vec<String> = (0..set_count)
        .map(|i| {
            let count = s
                .preview
                .as_ref()
                .and_then(|p| p.payload_counts.get(i))
                .copied()
                .unwrap_or_else(|| {
                    s.payload_sets
                        .get(i)
                        .map_or(0, |set| set.parsed_items().len())
                });
            format!("Set {} ({count})", i + 1)
        })
        .collect();
    let set_w = if size == Size::Compact {
        super::control_w(t, &set_labels[active.min(set_labels.len() - 1)], true)
    } else {
        set_labels
            .iter()
            .map(|l| super::control_w(t, l, false))
            .sum()
    };
    let set_seg = ui::segmented("intruder-payload-set", "Payload set", set_labels)
        .selected(Some(active))
        .on_select(|app: &mut App, _, i| {
            app.intruder.set_menu_open = false;
            app.intruder.active_set = i;
        })
        .fold(size, s.set_menu_open, |app: &mut App, open| {
            app.intruder.set_menu_open = open;
        })
        .build(cx);
    let toolbar = bar(
        app,
        cx,
        "intruder-payloads-bar",
        width,
        vec![Item::new(set_seg, set_w)],
    );

    let preset_names: Vec<String> = s
        .presets
        .iter()
        .map(|(name, vals)| format!("{name} ({})", vals.len()))
        .collect();
    let preset_select = ui::select("intruder-preset", "Preset")
        .options(preset_names)
        .selected((!s.presets.is_empty()).then_some(s.selected_preset))
        .open(s.preset_open)
        .on_open(|app: &mut App, open| app.intruder.preset_open = open)
        .on_choose(|app: &mut App, i| app.intruder.selected_preset = i)
        .max_w(TEXT_W)
        .build(cx);
    let set_hint = if set_count == 1 {
        "Set 1 feeds every §position§ in this attack mode."
    } else {
        "Each §position§ takes payloads from its own numbered set."
    };
    let source = form::section(
        cx,
        "intruder-payload-source",
        "Payload set",
        Some(set_hint),
        [form::row(
            cx,
            "intruder-preset-row",
            size,
            "Built-in list",
            "Replace the set with a preset, or add it after the payloads already there.",
            ui::controls(
                cx,
                [
                    preset_select,
                    ui::button(cx, "intruder-preset-load", "Load", Kind::Quiet)
                        .disabled(s.presets.is_empty())
                        .on_press(|app: &mut App, _| load_preset(app, false))
                        .build(cx),
                    ui::button(cx, "intruder-preset-append", "Append", Kind::Ghost)
                        .disabled(s.presets.is_empty())
                        .on_press(|app: &mut App, _| load_preset(app, true))
                        .build(cx),
                ],
            ),
        )],
    );

    let set = s.payload_sets.get(active);
    let items_text = set.map_or_else(String::new, |x| x.items_text.clone());
    let count = set.map_or(0, |x| x.parsed_items().len());
    let url_encode = set.map_or_else(String::new, |x| x.url_encode_chars.clone());
    let list = form::section(
        cx,
        "intruder-payload-list-section",
        "Payloads",
        None,
        [
            form::stacked(
                cx,
                "intruder-payload-list-row",
                &format!("{count} payload{}", if count == 1 { "" } else { "s" }),
                "One per line. Paste a list straight into the field.",
                ui::text_area(
                    format!("intruder-payload-list-{active}"),
                    "Payload list",
                    items_text,
                )
                .placeholder("101\n102\n103")
                .mono()
                .height(tk.control_h * LIST_ROWS)
                .on_change(move |app: &mut App, _, v| {
                    if let Some(set) = app.intruder.payload_sets.get_mut(active) {
                        set.items_text = v;
                    }
                    recompute_preview(app);
                })
                .build(cx),
            ),
            form::row(
                cx,
                "intruder-payload-add-row",
                size,
                "Add payload",
                "Adds one line at the end of the list.",
                ui::controls(
                    cx,
                    [
                        ui::field(
                            cx,
                            "intruder-payload-add",
                            "Payload to add",
                            s.add_payload.clone(),
                        )
                        .placeholder("admin")
                        .on_change(|app: &mut App, _, v| app.intruder.add_payload = v)
                        .on_submit(|app: &mut App, _| add_payload(app))
                        .build(cx)
                        .w(TEXT_W - tk.gap - super::control_w(t, "Add", true)),
                        ui::button(cx, "intruder-payload-add-button", "Add", Kind::Quiet)
                            .icon(Builtin::Plus)
                            .disabled(s.add_payload.is_empty())
                            .on_press(|app: &mut App, _| add_payload(app))
                            .build(cx),
                    ],
                ),
            ),
            form::row(
                cx,
                "intruder-payload-tidy-row",
                size,
                "Tidy the list",
                "Drop repeated lines, or empty the set.",
                ui::controls(
                    cx,
                    [
                        ui::button(cx, "intruder-payload-dedupe", "Deduplicate", Kind::Quiet)
                            .disabled(count < 2)
                            .on_press(|app: &mut App, _| dedupe_active_set(app))
                            .build(cx),
                        ui::button(cx, "intruder-payload-clear", "Clear", Kind::Danger)
                            .disabled(count == 0)
                            .on_press(|app: &mut App, _| edit_active(app, String::clear))
                            .build(cx),
                    ],
                ),
            ),
        ],
    );

    let processing = form::section(
        cx,
        "intruder-payload-processing",
        "Payload processing",
        None,
        [form::row(
            cx,
            "intruder-urlencode-row",
            size,
            "URL-encode these characters",
            "Each payload has them percent-encoded before it is placed. Empty sends payloads as typed.",
            ui::field(
                cx,
                &format!("intruder-urlencode-{active}"),
                "URL-encode characters",
                url_encode,
            )
            .placeholder("No encoding")
            .on_change(move |app: &mut App, _, v| {
                if let Some(set) = app.intruder.payload_sets.get_mut(active) {
                    set.url_encode_chars = v;
                }
                recompute_preview(app);
            })
            .build(cx)
            .w(TEXT_W),
        )],
    );

    page(
        cx,
        "intruder-payloads",
        toolbar,
        vec![source, list, processing],
    )
}

/// A number field for a settings row.
fn number(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    set: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    ui::field(cx, key, label, value.to_string())
        .on_change(move |app: &mut App, _, v| set(app, v))
        .build(cx)
        .w(NUMBER_W)
}

pub fn settings_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;
    let toolbar = bar(app, cx, "intruder-settings-bar", width, Vec::new());

    let engine = form::section(
        cx,
        "intruder-engine",
        "Request engine",
        Some("Every request passes the workspace scope and egress pacing."),
        [
            form::row(
                cx,
                "intruder-concurrency-row",
                size,
                "Concurrent requests",
                format!("1 to {MAX_INTRUDER_CONCURRENCY}."),
                number(
                    cx,
                    "intruder-concurrency",
                    "Concurrency",
                    &s.concurrency_text,
                    |app, v| {
                        app.intruder.pool.concurrency =
                            clamp_usize(&v, 1, MAX_INTRUDER_CONCURRENCY, 1);
                        app.intruder.concurrency_text = v;
                    },
                ),
            ),
            form::row(
                cx,
                "intruder-delay-row",
                size,
                "Delay between requests",
                "Milliseconds, with up to the jitter added at random.",
                ui::controls(
                    cx,
                    [
                        number(
                            cx,
                            "intruder-delay",
                            "Delay (ms)",
                            &s.delay_text,
                            |app, v| {
                                app.intruder.pool.delay_ms = clamp_u64(&v, 0, 600_000, 0);
                                app.intruder.delay_text = v;
                            },
                        ),
                        number(
                            cx,
                            "intruder-jitter",
                            "Jitter (ms)",
                            &s.jitter_text,
                            |app, v| {
                                app.intruder.pool.jitter_ms = clamp_u64(&v, 0, 600_000, 0);
                                app.intruder.jitter_text = v;
                            },
                        ),
                    ],
                ),
            ),
            form::row(
                cx,
                "intruder-max-requests-row",
                size,
                "Request limit",
                format!("The attack stops after this many, at most {MAX_INTRUDER_REQUESTS}."),
                number(
                    cx,
                    "intruder-max-requests",
                    "Max requests",
                    &s.max_requests_text,
                    |app, v| {
                        app.intruder.max_requests = clamp_usize(&v, 1, MAX_INTRUDER_REQUESTS, 500);
                        app.intruder.max_requests_text = v;
                        recompute_preview(app);
                    },
                ),
            ),
            form::row(
                cx,
                "intruder-retries-row",
                size,
                "Retries",
                "Times a failed request is sent again, 0 to 5.",
                number(
                    cx,
                    "intruder-retries",
                    "Retries",
                    &s.retries_text,
                    |app, v| {
                        app.intruder.pool.retries = clamp_u8(&v, 0, 5, 0);
                        app.intruder.retries_text = v;
                    },
                ),
            ),
            form::row(
                cx,
                "intruder-throttle-row",
                size,
                "Slow down on status",
                "Status codes that back the attack off, separated by commas.",
                ui::field(
                    cx,
                    "intruder-throttle-statuses",
                    "Throttle on status",
                    s.throttle_text.clone(),
                )
                .placeholder("429, 503")
                .on_change(|app: &mut App, _, v| {
                    app.intruder.pool.throttle_statuses = parse_throttle_list(&v);
                    app.intruder.throttle_text = v;
                })
                .build(cx)
                .w(TEXT_W),
            ),
            form::row(
                cx,
                "intruder-baseline-row",
                size,
                "Baseline request",
                "Send the template unchanged first, to compare each result with.",
                Checkbox::new("intruder-send-baseline", "Send baseline request first")
                    .state(s.send_baseline)
                    .on_change(|app: &mut App, _, c| app.intruder.send_baseline = c.is_on())
                    .build(cx),
            ),
        ],
    );

    let g = &s.grep;
    let flags = ui::option_list("intruder-grep-flags", "Match options")
        .two_columns(size != Size::Compact)
        .option(
            "intruder-grep-regex",
            "Regex",
            "The terms are regular expressions.",
            g.match_regex,
        )
        .option(
            "intruder-grep-case",
            "Case sensitive",
            "Upper and lower case differ.",
            g.case_sensitive,
        )
        .option(
            "intruder-grep-headers",
            "Search headers",
            "Look in the headers, not only the body.",
            g.include_headers,
        )
        .option(
            "intruder-grep-pause",
            "Pause on match",
            "Pause the attack at the first match.",
            g.pause_on_match,
        )
        .option(
            "intruder-grep-reflected",
            "Flag reflected payloads",
            "Mark responses that echo the payload.",
            g.flag_reflected,
        )
        .on_toggle(|app: &mut App, _, i, on| {
            let g = &mut app.intruder.grep;
            match i {
                0 => g.match_regex = on,
                1 => g.case_sensitive = on,
                2 => g.include_headers = on,
                3 => g.pause_on_match = on,
                _ => g.flag_reflected = on,
            }
        })
        .build(cx);
    let grep = form::section(
        cx,
        "intruder-grep-section",
        "Grep match",
        Some("Results flag the responses that contain a term."),
        [
            form::stacked(
                cx,
                "intruder-grep-terms-row",
                "Terms",
                "One per line.",
                ui::text_area(
                    "intruder-grep-terms",
                    "Grep match terms",
                    s.grep_terms_text.clone(),
                )
                .placeholder("Invalid password\nWelcome back")
                .mono()
                .height(tk.control_h * 3.0)
                .on_change(|app: &mut App, _, v| {
                    app.intruder.grep.match_terms = v
                        .lines()
                        .filter(|l| !l.is_empty())
                        .map(str::to_string)
                        .collect();
                    app.intruder.grep_terms_text = v;
                })
                .build(cx),
            ),
            col().w_full().pad_xy(0.0, tk.block).child(flags),
        ],
    );

    let mut rules: Vec<El<App>> = Vec::new();
    for (idx, rule) in s.grep.extract.iter().enumerate() {
        let name = ui::field(
            cx,
            &format!("intruder-extract-name-{idx}"),
            "Column",
            rule.name.clone(),
        )
        .placeholder("Column name")
        .on_change(move |app: &mut App, _, v| {
            if let Some(r) = app.intruder.grep.extract.get_mut(idx) {
                r.name = v;
            }
        })
        .build(cx);
        let pattern = ui::field(
            cx,
            &format!("intruder-extract-pattern-{idx}"),
            "Regex",
            rule.pattern.clone(),
        )
        .placeholder("Regex; capture group 1 is shown")
        .on_change(move |app: &mut App, _, v| {
            if let Some(r) = app.intruder.grep.extract.get_mut(idx) {
                r.pattern = v;
            }
        })
        .build(cx);
        let remove = ui::icon_button(
            cx,
            &format!("intruder-extract-remove-{idx}"),
            "Remove extract rule",
            Builtin::Close,
        )
        .on_press(move |app: &mut App, _| {
            if idx < app.intruder.grep.extract.len() {
                app.intruder.grep.extract.remove(idx);
            }
        })
        .build(cx);
        let entry = if size == Size::Compact {
            col()
                .w_full()
                .gap(tk.gap)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .child(name.w(0.0).grow(1.0))
                        .child(remove),
                )
                .child(pattern.w_full())
        } else {
            row()
                .w_full()
                .gap(tk.gap)
                .child(name.w(TEXT_W * 0.75).shrink(0.0))
                .child(pattern.w(0.0).grow(1.0))
                .child(remove.shrink(0.0))
        };
        rules.push(
            col()
                .key(format!("intruder-extract-{idx}"))
                .w_full()
                .pad_xy(0.0, tk.block)
                .child(entry),
        );
    }
    rules.push(
        row()
            .key("intruder-extract-add-row")
            .w_full()
            .pad_xy(0.0, tk.block)
            .child(
                ui::button(cx, "intruder-extract-add", "Add extract rule", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| {
                        app.intruder.grep.extract.push(ExtractRule {
                            name: String::new(),
                            pattern: String::new(),
                        });
                    })
                    .build(cx),
            )
            .child(el().grow(1.0)),
    );
    let extract = form::section(
        cx,
        "intruder-extract-section",
        "Grep extract",
        Some("Each rule adds a Results column with the text its regex captures."),
        rules,
    );

    page(
        cx,
        "intruder-settings",
        toolbar,
        vec![engine, grep, extract],
    )
}

#[cfg(test)]
mod tests {
    use super::appended;

    #[test]
    fn an_added_payload_is_one_new_last_line() {
        assert_eq!(appended("", "a"), "a");
        assert_eq!(appended("1\n2", "3"), "1\n2\n3");
        assert_eq!(appended("1\n2\n\n", "3"), "1\n2\n3");
    }
}

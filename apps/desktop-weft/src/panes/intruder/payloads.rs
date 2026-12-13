//! Payloads sub-tab of Intruder: payload set selector (1..N matching markers), built-in preset
//! picker (`penta_proxy::builtin_intruder_presets()`), custom newline-separated payload editor,
//! and Grep – Match / Grep – Extract configuration (`GrepSettings`).

use penta_proxy::ExtractRule;
use weft::kit::{Checkbox, Textarea, Tone};
use weft::{Align, Builtin, Cx, El, col, row, wrap_row};

use super::{recompute_preview, set_count_for};
use crate::App;
use crate::ui::{self, Kind, Size, Tokens, space, text as role};

fn load_preset(app: &mut App, append: bool) {
    let idx = app.intruder.selected_preset;
    let Some((_, values)) = app.intruder.presets.get(idx).cloned() else {
        return;
    };
    let set_idx = app
        .intruder
        .active_set
        .min(app.intruder.payload_sets.len().saturating_sub(1));
    if let Some(set) = app.intruder.payload_sets.get_mut(set_idx) {
        let joined = values.join("\n");
        if append && !set.items_text.trim().is_empty() {
            set.items_text.push('\n');
            set.items_text.push_str(&joined);
        } else {
            set.items_text = joined;
        }
    }
    recompute_preview(app);
}

fn dedupe_active_set(app: &mut App) {
    let set_idx = app
        .intruder
        .active_set
        .min(app.intruder.payload_sets.len().saturating_sub(1));
    if let Some(set) = app.intruder.payload_sets.get_mut(set_idx) {
        let mut seen = std::collections::HashSet::new();
        let kept: Vec<String> = set
            .items_text
            .lines()
            .filter(|l| !l.is_empty())
            .filter(|l| seen.insert((*l).to_string()))
            .map(str::to_string)
            .collect();
        set.items_text = kept.join("\n");
    }
    recompute_preview(app);
}

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;

    let set_count = set_count_for(s.mode, super::marker_count(&s.raw));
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
        .build(cx);

    let load_btn = ui::button(cx, "intruder-preset-load", "Load preset", Kind::Quiet)
        .disabled(s.presets.is_empty())
        .on_press(|app: &mut App, _| load_preset(app, false))
        .build(cx);
    let append_btn = ui::button(cx, "intruder-preset-append", "Append", Kind::Ghost)
        .disabled(s.presets.is_empty())
        .on_press(|app: &mut App, _| load_preset(app, true))
        .build(cx);
    let dedupe_btn = ui::button(cx, "intruder-payload-dedupe", "Deduplicate", Kind::Ghost)
        .on_press(|app: &mut App, _| dedupe_active_set(app))
        .build(cx);
    let clear_btn = ui::button(cx, "intruder-payload-clear", "Clear", Kind::Ghost)
        .on_press(move |app: &mut App, _| {
            if let Some(set) = app.intruder.payload_sets.get_mut(active) {
                set.items_text.clear();
            }
            recompute_preview(app);
        })
        .build(cx);

    let active_set = s.payload_sets.get(active);
    let items_text = active_set.map_or_else(String::new, |x| x.items_text.clone());
    let url_encode = active_set.map_or_else(String::new, |x| x.url_encode_chars.clone());
    let set_hint = if set_count == 1 {
        "Set 1 feeds every §position§ in this attack mode."
    } else {
        "Each §position§ pulls payloads from its own numbered set."
    };

    let preset_bar = wrap_row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(preset_select)
        .child(load_btn)
        .child(append_btn)
        .child(dedupe_btn)
        .child(clear_btn);

    let payload_section = col()
        .key("intruder-payloads-editor")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(set_seg)
                .child(role::caption(t, set_hint).tooltip(set_hint).min_w(0.0)),
        )
        .child(preset_bar)
        .child(role::label(t, "Payloads (one per line)"))
        .child(
            Textarea::new(
                format!("intruder-payload-list-{active}"),
                "Payload list",
                items_text,
            )
            .placeholder("101\n102\n103")
            .min_height(tk.control_h * 5.0)
            .on_change(move |app: &mut App, _, v| {
                if let Some(set) = app.intruder.payload_sets.get_mut(active) {
                    set.items_text = v;
                }
                recompute_preview(app);
            })
            .build(cx),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(role::label(t, "URL-encode chars"))
                .child(
                    ui::field(
                        cx,
                        &format!("intruder-urlencode-{active}"),
                        "URL-encode characters",
                        url_encode,
                    )
                    .placeholder("Leave empty to disable encoding")
                    .on_change(move |app: &mut App, _, v| {
                        if let Some(set) = app.intruder.payload_sets.get_mut(active) {
                            set.url_encode_chars = v;
                        }
                        recompute_preview(app);
                    })
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
                ),
        );

    // Grep – Match & Grep – Extract
    let grep_terms_area = Textarea::new(
        "intruder-grep-terms",
        "Grep match terms",
        s.grep_terms_text.clone(),
    )
    .placeholder("Flag responses containing these strings (one per line)")
    .min_height(tk.control_h * 3.0)
    .on_change(|app: &mut App, _, v| {
        app.intruder.grep_terms_text = v.clone();
        app.intruder.grep.match_terms = v
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
    })
    .build(cx);

    let grep_flags = wrap_row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            row().h(tk.control_h).align(Align::Center).child(
                Checkbox::new("intruder-grep-regex", "Regex")
                    .state(s.grep.match_regex)
                    .on_change(|app: &mut App, _, c| app.intruder.grep.match_regex = c.is_on())
                    .build(cx),
            ),
        )
        .child(
            row().h(tk.control_h).align(Align::Center).child(
                Checkbox::new("intruder-grep-case", "Case sensitive")
                    .state(s.grep.case_sensitive)
                    .on_change(|app: &mut App, _, c| app.intruder.grep.case_sensitive = c.is_on())
                    .build(cx),
            ),
        )
        .child(
            row().h(tk.control_h).align(Align::Center).child(
                Checkbox::new("intruder-grep-headers", "Search headers")
                    .state(s.grep.include_headers)
                    .on_change(|app: &mut App, _, c| app.intruder.grep.include_headers = c.is_on())
                    .build(cx),
            ),
        )
        .child(
            row().h(tk.control_h).align(Align::Center).child(
                Checkbox::new("intruder-grep-pause", "Pause on match")
                    .state(s.grep.pause_on_match)
                    .on_change(|app: &mut App, _, c| app.intruder.grep.pause_on_match = c.is_on())
                    .build(cx),
            ),
        )
        .child(
            row().h(tk.control_h).align(Align::Center).child(
                Checkbox::new("intruder-grep-reflected", "Flag reflected payloads")
                    .state(s.grep.flag_reflected)
                    .on_change(|app: &mut App, _, c| app.intruder.grep.flag_reflected = c.is_on())
                    .build(cx),
            ),
        );

    let mut extract_col = col().w_full().gap(tk.gap);
    for (idx, rule) in s.grep.extract.iter().enumerate() {
        let name_field = ui::field(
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
        let pat_field = ui::field(
            cx,
            &format!("intruder-extract-pattern-{idx}"),
            "Regex",
            rule.pattern.clone(),
        )
        .placeholder("Regex (capture group 1 shown)")
        .on_change(move |app: &mut App, _, v| {
            if let Some(r) = app.intruder.grep.extract.get_mut(idx) {
                r.pattern = v;
            }
        })
        .build(cx);
        let rm_btn = ui::icon_button(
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
                .gap(space::XS)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(name_field.w(0.0).grow(1.0))
                        .child(rm_btn),
                )
                .child(pat_field.w_full())
        } else {
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(name_field.w(150.0).shrink(0.0))
                .child(pat_field.w(0.0).grow(1.0))
                .child(rm_btn.shrink(0.0))
        };
        extract_col = extract_col.child(entry);
    }

    let add_extract = ui::button(cx, "intruder-extract-add", "Add extract rule", Kind::Quiet)
        .on_press(|app: &mut App, _| {
            app.intruder.grep.extract.push(ExtractRule {
                name: String::new(),
                pattern: String::new(),
            });
        })
        .build(cx);

    let grep_section = col()
        .key("intruder-grep-section")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .child(role::body_strong(t, "Grep – Match"))
        .child(grep_terms_area)
        .child(grep_flags)
        .child(ui::divider(t))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(role::body_strong(t, "Grep – Extract"))
                .child(ui::tag(
                    cx,
                    format!("{} rule(s)", s.grep.extract.len()),
                    Tone::Neutral,
                )),
        )
        .child(extract_col)
        .child(row().w_full().child(add_extract));

    col()
        .key("intruder-payloads")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(payload_section)
        .child(ui::divider(t))
        .child(grep_section)
}

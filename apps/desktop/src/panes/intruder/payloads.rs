//! Intruder's positions column (the tree of positions and their payloads) and its Settings
//! section: the request engine (`ResourcePool`, request cap, baseline) and Grep match and
//! extract (`GrepSettings`).

use proxy::replay::RedirectMode;
use proxy::{ExtractRule, MAX_INTRUDER_CONCURRENCY, MAX_INTRUDER_REQUESTS};
use weft::kit::Tone;
use weft::{Builtin, Cx, El, col, el, row, wrap_row};

use proxy::payloads::MAX_ITERATOR_POSITIONS;

use super::positions::set_mode;
use super::sets::{EditablePayloadSet, EditablePosition, EditableRule, KINDS, PayloadKind, RULES};
use super::{MODES, mode_desc, parse_throttle_list, plan_summary, recompute_preview, set_target};
use crate::App;
use ui::{self, FadeScroll, Kind, RailRow, Size, Tokens, form, space};

/// A number field's width: room for six digits.
const NUMBER_W: f32 = 96.0;
/// A text field's width in a settings row.
const TEXT_W: f32 = 240.0;
/// The payload list well's height.
const LIST_ROWS: f32 = 6.0;

const REDIRECTS: [(RedirectMode, &str); 4] = [
    (RedirectMode::Never, "Never"),
    (RedirectMode::SameHost, "On-site only"),
    (RedirectMode::InScope, "In-scope only"),
    (RedirectMode::Always, "Always"),
];
const REDIRECT_NOTE: &str = "Credentials stay with their origin: a redirect to another scheme, host or port takes only Accept, Content-Type, User-Agent and similar headers, never Authorization, cookies or custom headers.";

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

/// Change the payload set being edited, then the preview.
fn edit_set(app: &mut App, f: impl FnOnce(&mut EditablePayloadSet)) {
    let at = active_set(app);
    if let Some(set) = app.intruder.payload_sets.get_mut(at) {
        f(set);
    }
    recompute_preview(app);
}

/// Replace the set's list with a workspace file's lines, read through `WorkspaceRoot`.
fn load_file(app: &mut App) {
    let rel = app.intruder.file_path.trim().to_string();
    if rel.is_empty() || app.intruder.loading_file {
        return;
    }
    let Some(dir) = app.host.as_ref().map(|h| h.workspace_dir.clone()) else {
        return;
    };
    let at = active_set(app);
    app.intruder.loading_file = true;
    let path = rel.clone();
    let read = async move {
        tokio::task::spawn_blocking(move || {
            crate::panes::notes::read_confined_workspace_file(&dir, &path)
        })
        .await
    };
    app.spawn(read, move |app, _, result| {
        app.intruder.loading_file = false;
        match result.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(Some(text)) => {
                if fill_from_file(&mut app.intruder, at, &text) {
                    app.intruder.file_path.clear();
                    recompute_preview(app);
                } else {
                    app.toast(
                        Tone::Warning,
                        format!("'{rel}' was not loaded: another payload set is open now."),
                    );
                }
            }
            Ok(None) => app.toast(Tone::Danger, format!("No file '{rel}' in this workspace.")),
            Err(e) => app.toast(Tone::Danger, format!("Could not read '{rel}': {e}")),
        }
    });
}

/// Put `text`'s lines in set `at`, the set open when the read started, if it is still the one
/// open; `false` drops them.
fn fill_from_file(state: &mut super::State, at: usize, text: &str) -> bool {
    let open = state
        .active_set
        .min(state.payload_sets.len().saturating_sub(1));
    let Some(set) = state.payload_sets.get_mut(at).filter(|_| open == at) else {
        return false;
    };
    set.items_text = text
        .lines()
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    true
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

/// The least the column of positions takes beside the template or the results.
pub(super) const TREE_W: f32 = 360.0;

/// What the chosen node shows under the tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Node {
    Type,
    #[default]
    Payloads,
    Processing,
}

/// The values the template's positions hold, as the preview reads them.
fn position_values(s: &super::State) -> Vec<String> {
    s.preview.as_ref().map_or_else(Vec::new, |p| {
        p.positions
            .iter()
            .map(|v| {
                if v.is_empty() {
                    "(empty)".to_string()
                } else {
                    v.clone()
                }
            })
            .collect()
    })
}

/// A refusal from the engine as a sentence.
pub(super) fn plain_error(why: &str) -> String {
    let why = why.strip_prefix("invalid payload set: ").unwrap_or(why);
    let mut out: String = why
        .chars()
        .enumerate()
        .map(|(i, c)| if i == 0 { c.to_ascii_uppercase() } else { c })
        .collect();
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}

fn kind_label(kind: PayloadKind) -> &'static str {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or("", |(_, l)| *l)
}

/// The tree of what the attack puts where: each position, then its payload type, its list and
/// what happens to each payload. Sniper and Battering ram feed every position from one set.
fn tree_rows(s: &super::State, t: &weft::Theme) -> Vec<RailRow<App>> {
    let sets = s.set_count().max(1);
    let active = s.active_set.min(sets - 1);
    let values = position_values(s);
    let trail = |key: String, words: String| {
        ui::text::label(t, words.clone())
            .key(key)
            .color(t.colors.text_muted)
            .max_w(160.0)
            .max_lines(1)
            .tooltip(words)
    };
    let mut rows = Vec::new();
    for i in 0..sets {
        let set = s.payload_sets.get(i);
        let kind = set.map_or(PayloadKind::List, |x| x.kind);
        let open = i == active;
        let (name, value) = if sets == 1 && values.len() > 1 {
            ("All positions".to_string(), values.join(", "))
        } else if values.is_empty() {
            (format!("Position {}", i + 1), "not marked".to_string())
        } else {
            (
                format!("Position {}", i + 1),
                values.get(i).cloned().unwrap_or_default(),
            )
        };
        rows.push(
            ui::rail_row(format!("intruder-payload-set:{i}"), name)
                .trail(trail(format!("intruder-pos-tag-{i}"), value))
                .expanded(open)
                .on_press(move |app: &mut App, _| app.intruder.active_set = i),
        );
        if !open {
            continue;
        }
        let count = s
            .preview
            .as_ref()
            .and_then(|p| p.payload_counts.get(i))
            .copied()
            .unwrap_or_else(|| set.map_or(0, |x| x.parsed_items().len()));
        let rules = set.map_or(0, |x| x.rules.len());
        for (node, key, name, value) in [
            (
                Node::Type,
                "intruder-node-type",
                "Payload type",
                kind_label(kind).to_string(),
            ),
            (
                Node::Payloads,
                "intruder-node-payloads",
                "Payloads",
                count.to_string(),
            ),
            (
                Node::Processing,
                "intruder-node-processing",
                "Processing",
                ui::count_label(rules, "rule", "rules"),
            ),
        ] {
            rows.push(
                ui::rail_row(key, name)
                    .level(1)
                    .selected(s.node == node)
                    .trail(trail(format!("{key}-value"), value))
                    .on_press(move |app: &mut App, _| app.intruder.node = node),
            );
        }
    }
    rows
}

/// The right column: where the attack goes, the positions tree and the chosen node's settings.
pub(super) fn column(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;
    let sets = s.set_count().max(1);
    let active = s.active_set.min(sets - 1);

    let target = ui::field(cx, "intruder-target", "Target URL", s.target.clone())
        .placeholder("https://target.example")
        .on_change(|app: &mut App, _, v| {
            set_target(&mut app.intruder, v);
            recompute_preview(app);
        })
        .build(cx)
        .w_full()
        .tooltip("Origin every request of the attack goes to");
    let mode = ui::select("intruder-mode", "Attack mode")
        .max_w(TREE_W * 2.0)
        .options(MODES.iter().map(|(_, l)| *l))
        .selected(MODES.iter().position(|(m, _)| *m == s.mode))
        .open(s.mode_open)
        .on_open(|app: &mut App, open| app.intruder.mode_open = open)
        .on_choose(|app: &mut App, i| {
            if let Some((m, _)) = MODES.get(i) {
                set_mode(app, *m);
            }
        })
        .build(cx)
        .w_full();
    let attack = col()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.block)
        .child(form::field(
            cx,
            "intruder-target-field",
            "Target URL",
            target,
        ))
        .child(form::field(
            cx,
            "intruder-mode-field",
            "Attack mode",
            col().w_full().gap(space::XS).child(mode).child(
                ui::text::caption(t, mode_desc(s.mode))
                    .w_full()
                    .max_lines(3),
            ),
        ));

    let summary = plan_summary(app);
    let refused = s
        .build_error
        .as_deref()
        .or_else(|| s.preview.as_ref().and_then(|p| p.error.as_deref()))
        .map(plain_error)
        .or_else(|| {
            (s.position_count() == 0).then(|| "Mark a position to start the attack.".to_string())
        });
    let plan = col()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::XS)
        .gap(space::XS)
        .child(
            ui::text::label(t, summary.clone())
                .key("intruder-summary")
                .label(summary),
        )
        .children(refused.map(|why| form::error(t, "intruder-refused", &why).w_full()));

    let rows = tree_rows(s, t);
    let n = rows.len() as f32;
    let tree = col()
        .w_full()
        .shrink(0.0)
        .h(n * tk.control_h + (n - 1.0).max(0.0) * space::XXS + 2.0 * space::XS)
        .child(ui::rail_list(
            cx,
            "intruder-tree",
            "Payload positions",
            rows,
        ));

    let settings = col()
        .key("intruder-payload-set")
        .w_full()
        .shrink(0.0)
        .pad_xy(0.0, space::SM)
        .child(node_settings(app, cx, width, active, sets).fill(ui::color::rail(t)));

    let column = col()
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(ui::color::rail(t))
        .fade_scroll_y(cx, "intruder-column-scroll", ui::Surface::Rail)
        .child(attack)
        .child(plan)
        .child(tree)
        .child(settings);
    ui::part("intruder-positions-column")
        .body([column])
        .build(t)
        .w_full()
        .h_full()
}

/// The chosen node of set `active`.
fn node_settings(app: &App, cx: &Cx, width: f32, active: usize, set_count: usize) -> El<App> {
    let set = app.intruder.payload_sets.get(active);
    match app.intruder.node {
        Node::Type => type_group(app, cx, set, set_count),
        Node::Payloads => {
            let size = Size::of(width.min(TREE_W));
            match (set.map_or(PayloadKind::List, |x| x.kind), set) {
                (PayloadKind::List | PayloadKind::Usernames, _) | (_, None) => {
                    list_group(app, cx, active)
                }
                (PayloadKind::RecursiveGrep, Some(set)) => grep_section(cx, size, set),
                (PayloadKind::CopyOther, Some(set)) => copy_section(app, cx, size, set, set_count),
                (PayloadKind::CustomIterator, Some(set)) => iterator_section(cx, size, set),
                (PayloadKind::EcbBlockShuffler, Some(set)) => ecb_section(cx, size, set),
            }
        }
        Node::Processing => processing_group(app, cx, active),
    }
}

fn type_group(app: &App, cx: &Cx, set: Option<&EditablePayloadSet>, set_count: usize) -> El<App> {
    let t = cx.theme();
    let s = &app.intruder;
    let kind = set.map_or(PayloadKind::List, |x| x.kind);
    let type_select = ui::select("intruder-payload-type", "Payload type")
        .max_w(TREE_W * 2.0)
        .options(
            KINDS
                .iter()
                .map(|(_, l)| (*l).to_string())
                .collect::<Vec<_>>(),
        )
        .selected(KINDS.iter().position(|(k, _)| *k == kind))
        .open(s.type_open)
        .on_open(|app: &mut App, open| app.intruder.type_open = open)
        .on_choose(|app: &mut App, i| {
            app.intruder.type_open = false;
            if let Some(&(k, _)) = KINDS.get(i) {
                edit_set(app, |set| set.kind = k);
            }
        })
        .build(cx)
        .w_full();
    let note = if set_count == 1 {
        "One set feeds every position in this attack mode."
    } else {
        "Each position takes payloads from its own set."
    };
    form::group(
        cx,
        "intruder-payload-source",
        "",
        None,
        [
            form::field(
                cx,
                "intruder-payload-type-field",
                "Payload type",
                type_select,
            ),
            ui::text::caption(t, kind_help(kind)).w_full().max_lines(4),
            ui::text::caption(t, note).w_full().max_lines(3),
        ],
    )
}

/// The list of a Simple list or User names set, and the ways to fill it.
fn list_group(app: &App, cx: &Cx, active: usize) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;
    let set = s.payload_sets.get(active);
    let kind = set.map_or(PayloadKind::List, |x| x.kind);
    let items_text = set.map_or_else(String::new, |x| x.items_text.clone());
    let count = set.map_or(0, |x| x.parsed_items().len());
    let (list_label, help) = if kind == PayloadKind::Usernames {
        (
            ui::count_label(count, "name", "names"),
            "One person per line, as a full name or an email address; each gives its likely user names.",
        )
    } else {
        (
            ui::count_label(count, "payload", "payloads"),
            "One per line. Paste a list straight into the field.",
        )
    };
    let presets = s
        .presets
        .iter()
        .map(|(name, vals)| format!("{} ({})", preset_name(name), vals.len()))
        .collect::<Vec<_>>();
    let preset_select = ui::select("intruder-preset", "Preset")
        .max_w(TREE_W * 2.0)
        .options(presets)
        .selected((!s.presets.is_empty()).then_some(s.selected_preset))
        .open(s.preset_open)
        .on_open(|app: &mut App, open| app.intruder.preset_open = open)
        .on_choose(|app: &mut App, i| app.intruder.selected_preset = i)
        .build(cx)
        .w_full();
    let preset = col()
        .w_full()
        .gap(tk.gap)
        .child(preset_select)
        .child(ui::controls(
            cx,
            [
                ui::button(cx, "intruder-preset-load", "Load", Kind::Quiet)
                    .disabled(s.presets.is_empty())
                    .on_press(|app: &mut App, _| load_preset(app, false))
                    .build(cx),
                ui::button(cx, "intruder-preset-append", "Append", Kind::Quiet)
                    .disabled(s.presets.is_empty())
                    .on_press(|app: &mut App, _| load_preset(app, true))
                    .build(cx),
            ],
        ));
    let area = ui::text_area(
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
    .build(cx);
    let add = beside(
        cx,
        ui::field(
            cx,
            "intruder-payload-add",
            "Payload to add",
            s.add_payload.clone(),
        )
        .placeholder("admin")
        .on_change(|app: &mut App, _, v| app.intruder.add_payload = v)
        .on_submit(|app: &mut App, _| add_payload(app))
        .build(cx),
        ui::button(cx, "intruder-payload-add-button", "Add", Kind::Quiet)
            .icon(Builtin::Plus)
            .disabled(s.add_payload.is_empty())
            .on_press(|app: &mut App, _| add_payload(app))
            .build(cx),
    );
    let tidy = ui::controls(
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
    );
    let file = beside(
        cx,
        ui::field(
            cx,
            "intruder-payload-file",
            "Workspace file path",
            s.file_path.clone(),
        )
        .placeholder("wordlists/users.txt")
        .disabled(app.host.is_none())
        .on_change(|app: &mut App, _, v| app.intruder.file_path = v)
        .on_submit(|app: &mut App, _| load_file(app))
        .build(cx),
        ui::button(cx, "intruder-payload-file-load", "Load", Kind::Quiet)
            .loading(s.loading_file)
            .disabled(s.file_path.trim().is_empty() || app.host.is_none())
            .on_press(|app: &mut App, _| load_file(app))
            .build(cx),
    );
    let keep_domain = set.is_some_and(|x| x.keep_domain);
    let domain = (kind == PayloadKind::Usernames).then(|| {
        ui::checkbox("intruder-usernames-domain", "Keep the domain")
            .state(keep_domain)
            .on_change(|app: &mut App, _, _| edit_set(app, |s| s.keep_domain = !s.keep_domain))
            .build(cx)
    });
    form::group(
        cx,
        "intruder-payload-list-section",
        "",
        None,
        [
            form::field(cx, "intruder-preset-field", "Built-in list", preset),
            form::field(
                cx,
                "intruder-payload-list-field",
                &list_label,
                col()
                    .w_full()
                    .gap(tk.gap)
                    .child(area)
                    .child(ui::text::caption(t, help).w_full().max_lines(4))
                    .child(tidy),
            ),
            form::field(cx, "intruder-payload-add-field", "Add payload", add),
            form::field(
                cx,
                "intruder-payload-file-field",
                "Load from workspace file",
                file,
            ),
        ]
        .into_iter()
        .chain(domain),
    )
}

/// A field with its button beside it.
fn beside(cx: &Cx, field: El<App>, button: El<App>) -> El<App> {
    row()
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .align(weft::Align::Center)
        .child(field.w(0.0).grow(1.0))
        .child(button.shrink(0.0))
}

/// `common_api_paths` as words.
fn preset_name(key: &str) -> String {
    let words = key.replace('_', " ");
    let mut chars = words.chars();
    let first = chars.next().map(|c| c.to_ascii_uppercase());
    first
        .into_iter()
        .chain(chars)
        .collect::<String>()
        .replace("api", "API")
        .replace("sql", "SQL")
        .replace("xss", "XSS")
}

/// The rules each payload goes through, and the first payloads as they are sent.
fn processing_group(app: &App, cx: &Cx, active: usize) -> El<App> {
    let t = cx.theme();
    let s = &app.intruder;
    let set = s.payload_sets.get(active);
    let rules = set.map_or(&[][..], |x| &x.rules[..]);
    let url_encode = set.map_or_else(String::new, |x| x.url_encode_chars.clone());
    let add = ui::button(cx, "intruder-rule-add", "Add rule", Kind::Quiet)
        .icon(Builtin::Plus)
        .on_press(|app: &mut App, _| {
            edit_set(app, |s| s.rules.push(EditableRule::new(RULES[0].0)));
        })
        .build(cx);
    let encode = ui::field(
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
    .w_full();
    let sent = s
        .samples
        .as_ref()
        .ok()
        .and_then(|sets| sets.get(active))
        .filter(|list| !list.is_empty())
        .map(|list| {
            form::field(
                cx,
                "intruder-payload-preview",
                "First payloads as sent",
                col()
                    .w_full()
                    .children(list.iter().enumerate().map(|(i, p)| {
                        ui::text::figure(t, p.clone())
                            .key(format!("intruder-payload-preview-{i}"))
                            .max_lines(1)
                            .tooltip(p.clone())
                    })),
            )
        });
    form::group(
        cx,
        "intruder-payload-processing",
        "",
        None,
        rules
            .iter()
            .enumerate()
            .map(|(i, r)| rule_row(app, cx, i, r, rules.len()))
            .chain([
                ui::controls(cx, [add]),
                form::field(
                    cx,
                    "intruder-urlencode-field",
                    "URL-encode these characters",
                    encode,
                ),
            ])
            .chain(sent),
    )
}

fn kind_help(kind: PayloadKind) -> &'static str {
    match kind {
        PayloadKind::List => "Payloads typed, pasted, loaded from a file or a built-in list.",
        PayloadKind::Usernames => "Likely user names made from people's names and addresses.",
        PayloadKind::RecursiveGrep => {
            "Each payload is cut from the previous response; requests go one at a time."
        }
        PayloadKind::CopyOther => "The payload another set gives the same request.",
        PayloadKind::CustomIterator => "Every combination of one item from each position.",
        PayloadKind::EcbBlockShuffler => "A value's cipher blocks swapped or reordered.",
    }
}

/// A text field for a settings row, editing one of the set's strings.
fn set_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    set: impl Fn(&mut EditablePayloadSet, String) + 'static,
) -> El<App> {
    ui::field(cx, key, label, value.to_string())
        .placeholder(placeholder)
        .on_change(move |app: &mut App, _, v| edit_set(app, |s| set(s, v)))
        .build(cx)
        .w(TEXT_W)
}

fn grep_section(cx: &Cx, size: Size, set: &EditablePayloadSet) -> El<App> {
    let g = &set.grep;
    let row = |key: &str, label: &str, help: &str, control: El<App>| {
        form::row(cx, key, size, label, help, control)
    };
    form::section(
        cx,
        "intruder-grep-source",
        "Recursive grep",
        Some(
            "Each chain starts from the first payload. Sniper runs one chain per position; in Cluster bomb this must be the last set, and each combination of the others gets its own chain.",
        ),
        [
            row(
                "intruder-grep-initial-row",
                "First payload",
                "Sent in the first request.",
                set_field(
                    cx,
                    "intruder-grep-initial",
                    "First payload",
                    &g.initial,
                    "guest",
                    |s, v| {
                        s.grep.initial = v;
                    },
                ),
            ),
            row(
                "intruder-grep-after-row",
                "Take the text after",
                "The next payload starts after this text in the response.",
                set_field(
                    cx,
                    "intruder-grep-after",
                    "Take the text after",
                    &g.start_after,
                    "token=",
                    |s, v| {
                        s.grep.start_after = v;
                    },
                ),
            ),
            row(
                "intruder-grep-end-row",
                "Up to",
                "Empty takes the rest of the line.",
                set_field(cx, "intruder-grep-end", "Up to", &g.end_at, "&", |s, v| {
                    s.grep.end_at = v
                }),
            ),
            row(
                "intruder-grep-regex-row",
                "Or a regular expression",
                "Its first group is the next payload; used in place of the two fields above.",
                set_field(
                    cx,
                    "intruder-grep-regex",
                    "Regular expression",
                    &g.regex,
                    "next=(\\w+)",
                    |s, v| {
                        s.grep.regex = v;
                    },
                ),
            ),
            row(
                "intruder-grep-options-row",
                "Options",
                "",
                ui::controls(
                    cx,
                    [
                        ui::checkbox("intruder-grep-stop", "Stop on a repeated payload")
                            .state(g.stop_on_duplicate)
                            .on_change(|app: &mut App, _, _| {
                                edit_set(app, |s| {
                                    s.grep.stop_on_duplicate = !s.grep.stop_on_duplicate
                                });
                            })
                            .build(cx),
                        ui::checkbox("intruder-grep-body", "Body only")
                            .state(g.exclude_headers)
                            .on_change(|app: &mut App, _, _| {
                                edit_set(app, |s| s.grep.exclude_headers = !s.grep.exclude_headers);
                            })
                            .build(cx),
                    ],
                ),
            ),
        ],
    )
}

fn copy_section(
    app: &App,
    cx: &Cx,
    size: Size,
    set: &EditablePayloadSet,
    set_count: usize,
) -> El<App> {
    let select = ui::select("intruder-copy-from", "Copy from")
        .options(
            (1..=set_count.max(1))
                .map(|n| format!("Set {n}"))
                .collect::<Vec<_>>(),
        )
        .selected(Some(set.copy_from))
        .open(app.intruder.copy_open)
        .on_open(|app: &mut App, open| app.intruder.copy_open = open)
        .on_choose(|app: &mut App, i| {
            app.intruder.copy_open = false;
            edit_set(app, |s| s.copy_from = i);
        })
        .max_w(TEXT_W)
        .build(cx);
    form::section(
        cx,
        "intruder-copy-source",
        "Copy other payload",
        Some("Needs Pitchfork or Cluster bomb, and a set other than this one."),
        [form::row(
            cx,
            "intruder-copy-from-row",
            size,
            "Copy from",
            "Each request gets that set's payload, put through this set's processing.",
            select,
        )],
    )
}

fn iterator_section(cx: &Cx, size: Size, set: &EditablePayloadSet) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let last = set.iterator.len();
    let rows = set.iterator.iter().enumerate().map(|(i, p)| {
        let EditablePosition {
            items_text,
            separator,
        } = p;
        let remove = ui::icon_button(
            cx,
            &format!("intruder-iterator-remove-{i}"),
            "Remove position",
            Builtin::Close,
        )
        .disabled(last <= 1)
        .on_press(move |app: &mut App, _| {
            edit_set(app, |s| {
                if i < s.iterator.len() && s.iterator.len() > 1 {
                    s.iterator.remove(i);
                }
            });
        })
        .build(cx)
        .tooltip("Remove position");
        form::stacked(
            cx,
            &format!("intruder-iterator-{i}-row"),
            &format!("Position {}", i + 1),
            "One item per line, then the separator put after each.",
            col()
                .w_full()
                .gap(tk.gap)
                .child(
                    ui::text_area(
                        format!("intruder-iterator-{i}"),
                        "Position items",
                        items_text.clone(),
                    )
                    .mono()
                    .height(tk.control_h * 3.0)
                    .on_change(move |app: &mut App, _, v| {
                        edit_set(app, |s| {
                            if let Some(p) = s.iterator.get_mut(i) {
                                p.items_text = v;
                            }
                        });
                    })
                    .build(cx),
                )
                .child(ui::controls(
                    cx,
                    [
                        ui::field(
                            cx,
                            &format!("intruder-iterator-sep-{i}"),
                            "Separator",
                            separator.clone(),
                        )
                        .placeholder("Separator")
                        .on_change(move |app: &mut App, _, v| {
                            edit_set(app, |s| {
                                if let Some(p) = s.iterator.get_mut(i) {
                                    p.separator = v;
                                }
                            });
                        })
                        .build(cx)
                        .w(NUMBER_W),
                        remove,
                    ],
                )),
        )
    });
    let add = form::row(
        cx,
        "intruder-iterator-add-row",
        size,
        "Add a position",
        format!("Up to {MAX_ITERATOR_POSITIONS}; the last position changes fastest."),
        ui::button(cx, "intruder-iterator-add", "Add position", Kind::Quiet)
            .icon(Builtin::Plus)
            .disabled(last >= MAX_ITERATOR_POSITIONS)
            .on_press(|app: &mut App, _| edit_set(app, EditablePayloadSet::add_position))
            .build(cx),
    );
    form::section(
        cx,
        "intruder-iterator-source",
        "Custom iterator",
        None,
        rows.chain([add]).collect::<Vec<_>>(),
    )
}

fn ecb_section(cx: &Cx, size: Size, set: &EditablePayloadSet) -> El<App> {
    form::section(
        cx,
        "intruder-ecb-source",
        "ECB block shuffler",
        Some("Swaps every pair of blocks, or tries every ordering of up to 8 blocks."),
        [
            form::row(
                cx,
                "intruder-ecb-value-row",
                size,
                "Value",
                "Empty takes the value the position holds in the request.",
                set_field(
                    cx,
                    "intruder-ecb-value",
                    "Value",
                    &set.ecb_value,
                    "The position's value",
                    |s, v| {
                        s.ecb_value = v;
                    },
                ),
            ),
            form::row(
                cx,
                "intruder-ecb-block-row",
                size,
                "Block size",
                "Bytes per block: 8 for DES, 16 for AES.",
                ui::field(
                    cx,
                    "intruder-ecb-block",
                    "Block size",
                    set.ecb_block.clone(),
                )
                .on_change(|app: &mut App, _, v| edit_set(app, |s| s.ecb_block = v))
                .build(cx)
                .w(NUMBER_W),
            ),
            form::row(
                cx,
                "intruder-ecb-options-row",
                size,
                "Options",
                "",
                ui::controls(
                    cx,
                    [
                        ui::checkbox("intruder-ecb-hex", "Value is hex")
                            .state(set.ecb_hex)
                            .on_change(|app: &mut App, _, _| {
                                edit_set(app, |s| s.ecb_hex = !s.ecb_hex)
                            })
                            .build(cx),
                        ui::checkbox("intruder-ecb-every", "Every ordering")
                            .state(set.ecb_every_order)
                            .on_change(|app: &mut App, _, _| {
                                edit_set(app, |s| s.ecb_every_order = !s.ecb_every_order);
                            })
                            .build(cx),
                    ],
                ),
            ),
        ],
    )
}

/// A processing rule's row: its kind, its fields, and buttons to move or remove it.
fn rule_row(app: &App, cx: &Cx, i: usize, rule: &EditableRule, count: usize) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let kind = ui::select(&format!("intruder-rule-kind-{i}"), "Rule")
        .options(
            RULES
                .iter()
                .map(|(_, l)| (*l).to_string())
                .collect::<Vec<_>>(),
        )
        .selected(Some(rule.kind.index()))
        .open(app.intruder.rule_open == Some(i))
        .on_open(move |app: &mut App, open| app.intruder.rule_open = open.then_some(i))
        .on_choose(move |app: &mut App, k| {
            app.intruder.rule_open = None;
            if let Some(&(kind, _)) = RULES.get(k) {
                edit_set(app, |s| {
                    if let Some(r) = s.rules.get_mut(i) {
                        *r = EditableRule::new(kind);
                    }
                });
            }
        })
        .max_w(TEXT_W)
        .build(cx);
    let fields = rule.kind.fields().iter().enumerate().map(|(f, label)| {
        let value = if f == 0 { &rule.a } else { &rule.b };
        ui::field(cx, &format!("intruder-rule-{i}-{f}"), label, value.clone())
            .placeholder(*label)
            .on_change(move |app: &mut App, _, v| {
                edit_set(app, |s| {
                    if let Some(r) = s.rules.get_mut(i) {
                        if f == 0 { r.a = v } else { r.b = v }
                    }
                });
            })
            .build(cx)
            .w(NUMBER_W + tk.inset)
    });
    let shift = |key: &str, label: &str, icon: Builtin, to: Option<usize>| {
        ui::icon_button(cx, &format!("intruder-rule-{key}-{i}"), label, icon)
            .disabled(to.is_none())
            .on_press(move |app: &mut App, _| {
                if let Some(to) = to {
                    edit_set(app, |s| {
                        if to < s.rules.len() && i < s.rules.len() {
                            s.rules.swap(i, to);
                        }
                    });
                }
            })
            .build(cx)
            .tooltip(label)
    };
    let buttons = [
        shift("up", "Move rule up", Builtin::ArrowUp, i.checked_sub(1)),
        shift(
            "down",
            "Move rule down",
            Builtin::ArrowDown,
            (i + 1 < count).then_some(i + 1),
        ),
        ui::icon_button(
            cx,
            &format!("intruder-rule-remove-{i}"),
            "Remove rule",
            Builtin::Close,
        )
        .on_press(move |app: &mut App, _| {
            edit_set(app, |s| {
                if i < s.rules.len() {
                    s.rules.remove(i);
                }
            });
        })
        .build(cx)
        .tooltip("Remove rule"),
    ];
    wrap_row()
        .key(format!("intruder-rule-{i}"))
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(tk.gap)
        .align(weft::Align::Center)
        .child(
            ui::text::figure(t, format!("{}", i + 1))
                .w(space::LG)
                .shrink(0.0),
        )
        .child(kind)
        .children(fields)
        .child(el().grow(1.0))
        .children(buttons)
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

pub fn settings_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;
    let one_at_a_time = s.preview.as_ref().is_some_and(|p| p.one_at_a_time);
    let concurrency_help = if one_at_a_time {
        "Recursive grep takes each payload from the response before it, so this attack sends one request at a time.".to_string()
    } else {
        format!("1 to {MAX_INTRUDER_CONCURRENCY}.")
    };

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
                concurrency_help,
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
                "Delay (ms)",
                "Wait this long between requests.",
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
            ),
            form::row(
                cx,
                "intruder-jitter-row",
                size,
                "Jitter (ms)",
                "Up to this much more, at random.",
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
                ui::checkbox("intruder-send-baseline", "Send baseline request first")
                    .state(s.send_baseline)
                    .on_change(|app: &mut App, _, c| app.intruder.send_baseline = c.is_on())
                    .build(cx),
            ),
        ],
    );

    let redirect_select = ui::select("intruder-redirect", "Follow redirects")
        .options(REDIRECTS.map(|(_, l)| l))
        .selected(REDIRECTS.iter().position(|(m, _)| *m == s.pool.redirects))
        .open(s.redirect_open)
        .on_open(|app: &mut App, open| app.intruder.redirect_open = open)
        .on_choose(|app: &mut App, i| {
            app.intruder.redirect_open = false;
            if let Some((mode, _)) = REDIRECTS.get(i) {
                app.intruder.pool.redirects = *mode;
            }
        })
        .max_w(TEXT_W)
        .build(cx);
    let redirects = form::section_notes(
        cx,
        "intruder-redirects",
        "Redirects",
        Some("What a request does when the answer is a redirect."),
        [form::row(
            cx,
            "intruder-redirect-row",
            size,
            "Follow redirects",
            "A result then shows the last response of the chain; every hop is recorded in History.",
            redirect_select,
        )],
        [REDIRECT_NOTE],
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
    let add = form::actions(
        "intruder-extract-add-row",
        [
            ui::button(cx, "intruder-extract-add", "Add extract rule", Kind::Quiet)
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| {
                    app.intruder.grep.extract.push(ExtractRule {
                        name: String::new(),
                        pattern: String::new(),
                    });
                })
                .build(cx),
        ],
    );
    let extract = col()
        .w_full()
        .child(form::section(
            cx,
            "intruder-extract-section",
            "Grep extract",
            Some("Each rule adds a Results column with the text its regex captures."),
            rules,
        ))
        .child(add);

    col().key("intruder-settings").w_full().h_full().child(
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "intruder-settings-scroll", ui::Surface::Island)
            .pad_xy(tk.inset, space::LG)
            .child(form::column(
                "intruder-settings-column",
                form::sections(
                    "intruder-settings-sections",
                    vec![engine, redirects, grep, extract],
                ),
            )),
    )
}

#[cfg(test)]
mod tests {
    use super::super::State;
    use super::{EditablePayloadSet, appended, fill_from_file};

    #[test]
    fn a_file_read_lands_only_in_the_set_it_was_started_for() {
        let mut state = State {
            payload_sets: vec![
                EditablePayloadSet::new(&["a"]),
                EditablePayloadSet::new(&["b"]),
            ],
            active_set: 0,
            ..State::default()
        };
        assert!(fill_from_file(&mut state, 0, "x\n\ny\n"));
        assert_eq!(state.payload_sets[0].items_text, "x\ny");
        state.active_set = 1;
        assert!(!fill_from_file(&mut state, 0, "z"));
        assert_eq!(state.payload_sets[0].items_text, "x\ny");
        assert_eq!(state.payload_sets[1].items_text, "b");
        state.payload_sets.truncate(1);
        assert!(
            !fill_from_file(&mut state, 1, "z"),
            "a set that is gone takes nothing"
        );
    }

    #[test]
    fn an_added_payload_is_one_new_last_line() {
        assert_eq!(appended("", "a"), "a");
        assert_eq!(appended("1\n2", "3"), "1\n2\n3");
        assert_eq!(appended("1\n2\n\n", "3"), "1\n2\n3");
    }
}

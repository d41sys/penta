//! Positions section of Intruder: the target row (target URL, attack mode, the attack's
//! controls), one row of `§marker§` actions, and the raw HTTP template in a part filling the
//! rest.

use proxy::IntruderMode;
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Cx, El, col, wrap_row};

use super::{
    MODES, attack_items, auto_markers, clear_markers, insert_marker_in_template, mode_desc,
    plan_summary, recompute_preview, select_w, set_target,
};
use crate::App;
use ui::{self, Item, Kind, Size, Tokens, space, text_w};

/// A target field never narrower than this before the toolbar folds the rest.
const TARGET_MIN_W: f32 = 160.0;

fn set_mode(app: &mut App, mode: IntruderMode) {
    app.intruder.mode = mode;
    app.intruder.mode_open = false;
    recompute_preview(app);
}

fn add_marker(app: &mut App) {
    app.intruder.raw = insert_marker_in_template(&app.intruder.raw);
    app.intruder.marker_note = None;
    recompute_preview(app);
}

/// Auto §: every query, cookie and form or JSON body value becomes a position. A request with
/// none of those keeps its template (and the positions already in it), and the note says why.
pub(super) fn auto_mark(app: &mut App) {
    let marked = auto_markers(&app.intruder.raw);
    let found = marked.matches('§').count() / 2;
    if found == 0 {
        app.intruder.marker_note = Some(
            "No query, cookie or body values to mark. Use Add § for a path segment.".to_string(),
        );
        return;
    }
    app.intruder.raw = marked;
    app.intruder.marker_note = Some(ui::count_label(found, "value marked", "values marked"));
    recompute_preview(app);
}

fn clear(app: &mut App) {
    app.intruder.raw = clear_markers(&app.intruder.raw);
    app.intruder.marker_note = None;
    recompute_preview(app);
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;

    let mode_idx = MODES.iter().position(|(m, _)| *m == s.mode).unwrap_or(0);
    let mode_w = select_w(t, MODES.iter().map(|(_, l)| *l));
    let mode_select = ui::select("intruder-mode", "Attack mode")
        .options(MODES.iter().map(|(_, l)| *l))
        .selected(Some(mode_idx))
        .open(s.mode_open)
        .on_open(|app: &mut App, open| app.intruder.mode_open = open)
        .on_choose(|app: &mut App, i| {
            if let Some((m, _)) = MODES.get(i) {
                set_mode(app, *m);
            }
        })
        .build(cx)
        .tooltip(mode_desc(s.mode));
    let mode_menu = MODES
        .iter()
        .map(|&(m, l)| {
            MenuOption::new(l)
                .checked(s.mode == m)
                .on_press(move |app: &mut App, _| set_mode(app, m))
        })
        .collect();

    let target_field = ui::field(cx, "intruder-target", "Target URL", s.target.clone())
        .placeholder("https://target.example")
        .on_change(|app: &mut App, _, v| {
            set_target(&mut app.intruder, v);
            recompute_preview(app);
        })
        .build(cx)
        .tooltip("Origin every request of the attack goes to");

    // The field takes the room the select and Start leave, so the gaps between the three are
    // the toolbar's own.
    let mut target_row = ui::toolbar("intruder-target-row", width)
        .start(Item::fill(target_field, TARGET_MIN_W))
        .start(
            Item::new(mode_select, mode_w)
                .fold(1, MenuOption::new("Attack mode").submenu(mode_menu)),
        );
    for item in attack_items(app, cx).0 {
        target_row = target_row.end(item);
    }

    let summary = plan_summary(app);
    let summary_w = text_w(tk.text.label.size, &summary);
    let marker_hint = "Wrap payload positions in §markers§; Content-Length follows each payload";
    let marker_button = |key: &str, label: &str, tip: &'static str, press: fn(&mut App)| {
        Item::new(
            ui::button(cx, key, label, Kind::Quiet)
                .on_press(move |app: &mut App, _| press(app))
                .build(cx)
                .tooltip(tip),
            ui::control_w(t, label, false),
        )
    };
    let marker_row = ui::toolbar("intruder-marker-controls", width)
        .start(marker_button(
            "intruder-add-marker",
            "Add §",
            marker_hint,
            add_marker,
        ))
        .start(marker_button(
            "intruder-auto-marker",
            "Auto §",
            "Mark every query, cookie and body value",
            auto_mark,
        ))
        .start(marker_button(
            "intruder-clear-marker",
            "Clear §",
            "Remove every § from the template",
            clear,
        ))
        .end(
            Item::new(
                ui::text::label(t, summary.clone())
                    .key("intruder-summary")
                    .label(summary.clone()),
                summary_w,
            )
            .fold(1, MenuOption::new(summary).disabled(true)),
        )
        .build(app, cx);

    // What the template needs to say sits in its strip, so the editor never moves.
    let err = s
        .build_error
        .as_deref()
        .or_else(|| s.preview.as_ref().and_then(|p| p.error.as_deref()));
    let status = match (err, s.marker_note.as_deref()) {
        (Some(e), _) => Some((e.to_string(), Tone::Warning)),
        (None, Some(note)) => Some((note.to_string(), Tone::Neutral)),
        (None, None) => None,
    };
    let strip = ui::part::title_strip(
        t,
        "intruder-template-strip",
        Some("Request template"),
        None,
        status,
        [],
    );
    let editor = ui::code_editor(
        cx,
        "intruder-template",
        CodeEditor::new(
            "intruder-template-code",
            "HTTP request template",
            s.raw.clone(),
        )
        .language("http")
        .on_change(|app: &mut App, _, next| {
            app.intruder.raw = next;
            app.intruder.marker_note = None;
            recompute_preview(app);
        }),
    );
    let template = ui::part("intruder-template")
        .bar(strip)
        .body([editor])
        .build(t)
        .w_full()
        .grow(1.0)
        .h(0.0);

    let mut out = col()
        .key("intruder-positions")
        .w_full()
        .h_full()
        .child(target_row.build(app, cx))
        .child(marker_row)
        .child(template);

    if let Some(preview) = s.preview.as_ref().filter(|p| !p.positions.is_empty()) {
        let mut strip = wrap_row()
            .key("intruder-positions-tags")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(space::XS);
        let shown = if size == Size::Compact { 8 } else { 32 };
        for (idx, val) in preview.positions.iter().take(shown).enumerate() {
            let words = if val.is_empty() { "(empty)" } else { val };
            strip = strip.child(
                ui::tag(cx, format!("§{} {words}", idx + 1), Tone::Neutral)
                    .key(format!("intruder-pos-tag-{idx}")),
            );
        }
        out = out.child(strip);
    }
    out
}

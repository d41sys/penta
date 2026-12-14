//! Positions section of Intruder: the target row (target URL, attack mode, the attack's
//! controls), one row of `§marker§` actions, and the raw HTTP template filling the rest.

use penta_proxy::IntruderMode;
use weft::kit::{Banner, CodeEditor, MenuOption, Tone};
use weft::{Cx, El, col, wrap_row};

use super::{
    MODES, attack_items, auto_markers, clear_markers, control_w, insert_marker_in_template,
    mode_desc, plan_summary, recompute_preview, select_w,
};
use crate::App;
use crate::ui::{self, Item, Kind, Size, Tokens, space, text_w};

/// A target field never narrower than this before the toolbar folds the rest.
const TARGET_MIN_W: f32 = 160.0;

fn set_mode(app: &mut App, mode: IntruderMode) {
    app.intruder.mode = mode;
    app.intruder.mode_open = false;
    recompute_preview(app);
}

fn add_marker(app: &mut App) {
    app.intruder.raw = insert_marker_in_template(&app.intruder.raw);
    recompute_preview(app);
}

fn auto_mark(app: &mut App) {
    app.intruder.raw = auto_markers(&app.intruder.raw);
    recompute_preview(app);
}

fn clear(app: &mut App) {
    app.intruder.raw = clear_markers(&app.intruder.raw);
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

    let (attack, attack_w) = attack_items(app, cx);
    let room = width - 2.0 * tk.inset - mode_w - attack_w - 2.0 * tk.gap;
    let target_w = room.max(TARGET_MIN_W);
    let target_field = ui::field(cx, "intruder-target", "Target URL", s.target.clone())
        .placeholder("https://target.example")
        .on_change(|app: &mut App, _, v| {
            app.intruder.target = v;
            recompute_preview(app);
        })
        .build(cx)
        .w(target_w)
        .tooltip("Origin every request of the attack goes to");

    let mut target_row = ui::toolbar("intruder-target-row", width)
        .start(Item::new(target_field, target_w))
        .start(
            Item::new(mode_select, mode_w)
                .fold(1, MenuOption::new("Attack mode").submenu(mode_menu)),
        );
    for item in attack {
        target_row = target_row.end(item);
    }

    let summary = plan_summary(s);
    let summary_w = text_w(tk.text.label.size, &summary);
    let marker_hint = "Wrap payload positions in §markers§; Content-Length follows each payload";
    let marker_row = ui::toolbar("intruder-marker-controls", width)
        .start(Item::new(
            ui::button(cx, "intruder-add-marker", "Add §", Kind::Quiet)
                .on_press(|app: &mut App, _| add_marker(app))
                .build(cx)
                .tooltip(marker_hint),
            control_w(t, "Add §", false),
        ))
        .start(Item::new(
            ui::button(cx, "intruder-auto-marker", "Auto §", Kind::Quiet)
                .on_press(|app: &mut App, _| auto_mark(app))
                .build(cx)
                .tooltip("Mark query, cookie and body values"),
            control_w(t, "Auto §", false),
        ))
        .start(Item::new(
            ui::button(cx, "intruder-clear-marker", "Clear §", Kind::Ghost)
                .on_press(|app: &mut App, _| clear(app))
                .build(cx),
            control_w(t, "Clear §", false),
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

    let mut out = col()
        .key("intruder-positions")
        .w_full()
        .h_full()
        .child(target_row.build(app, cx))
        .child(marker_row)
        .child(ui::divider(t));

    let err = s
        .build_error
        .as_deref()
        .or_else(|| s.preview.as_ref().and_then(|p| p.error.as_deref()));
    if let Some(msg) = err {
        out = out.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(Banner::callout("intruder-preview-error", Tone::Warning, msg).build(cx)),
        );
    }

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
            recompute_preview(app);
        }),
    );
    out = out.child(col().w_full().grow(1.0).h(0.0).child(editor));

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
        out = out.child(ui::divider(t)).child(strip);
    }
    out
}

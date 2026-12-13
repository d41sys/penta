//! Target & Positions sub-tab of Intruder: target URL, attack mode selector, raw HTTP
//! template editor with `§marker§` helpers, concurrency & throttle controls, and live preview.

use penta_proxy::{IntruderMode, MAX_INTRUDER_CONCURRENCY, MAX_INTRUDER_REQUESTS};
use weft::kit::{Banner, Checkbox, CodeEditor, Tone};
use weft::{Align, Cx, El, col, row, wrap_row};

use super::{
    MODES, auto_markers, clear_markers, insert_marker_in_template, mode_desc, parse_throttle_list,
    recompute_preview,
};
use crate::App;
use crate::ui::{self, Kind, Size, Tokens, space, text as role};

fn named(cx: &Cx, label: &str, field: El<App>) -> El<App> {
    let t = cx.theme();
    col()
        .gap(space::XS)
        .min_w(0.0)
        .child(role::label(t, label).tooltip(label).min_w(0.0))
        .child(field)
}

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

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;

    let mode_idx = MODES.iter().position(|(m, _)| *m == s.mode).unwrap_or(0);
    let target_field = ui::field(cx, "intruder-target", "Target URL", s.target.clone())
        .placeholder("https://target.example")
        .on_change(|app: &mut App, _, v| {
            app.intruder.target = v;
            recompute_preview(app);
        })
        .build(cx);

    let mode_select = ui::select("intruder-mode", "Attack mode")
        .options(MODES.iter().map(|(_, l)| *l))
        .selected(Some(mode_idx))
        .open(s.mode_open)
        .on_open(|app: &mut App, open| app.intruder.mode_open = open)
        .on_choose(|app: &mut App, i| {
            if let Some((m, _)) = MODES.get(i) {
                app.intruder.mode = *m;
                recompute_preview(app);
            }
        })
        .build(cx);

    let top_row = if size == Size::Compact {
        col()
            .w_full()
            .gap(tk.gap)
            .child(named(cx, "Target URL", target_field.w_full()))
            .child(named(cx, "Attack mode", mode_select))
    } else {
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::End)
            .child(
                named(cx, "Target URL", target_field.w_full())
                    .w(0.0)
                    .grow(1.0),
            )
            .child(named(cx, "Attack mode", mode_select).shrink(0.0))
    };

    let desc = mode_desc(s.mode);

    let add_btn = ui::button(cx, "intruder-add-marker", "Add §", Kind::Quiet)
        .on_press(|app: &mut App, _| {
            app.intruder.raw = insert_marker_in_template(&app.intruder.raw);
            recompute_preview(app);
        })
        .build(cx);
    let auto_btn = ui::button(cx, "intruder-auto-marker", "Auto §", Kind::Quiet)
        .on_press(|app: &mut App, _| {
            app.intruder.raw = auto_markers(&app.intruder.raw);
            recompute_preview(app);
        })
        .build(cx);
    let clear_btn = ui::button(cx, "intruder-clear-marker", "Clear §", Kind::Ghost)
        .on_press(|app: &mut App, _| {
            app.intruder.raw = clear_markers(&app.intruder.raw);
            recompute_preview(app);
        })
        .build(cx);

    let marker_bar = row()
        .key("intruder-marker-controls")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(add_btn)
        .child(auto_btn)
        .child(clear_btn)
        .child(
            role::caption(
                t,
                "Wrap payload positions with §markers§. Content-Length is updated per request.",
            )
            .tooltip(
                "Wrap payload positions with §markers§. Content-Length is updated per request.",
            )
            .min_w(0.0)
            .grow(1.0),
        );

    let mut positions_strip = wrap_row()
        .key("intruder-positions-tags")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::XS)
        .gap(space::XS)
        .align(Align::Center);
    if let Some(preview) = &s.preview {
        for (idx, val) in preview.positions.iter().enumerate() {
            let shown = if val.is_empty() {
                "(empty)"
            } else {
                val.as_str()
            };
            positions_strip = positions_strip.child(
                ui::tag(cx, format!("§{} {shown}", idx + 1), Tone::Neutral)
                    .key(format!("intruder-pos-tag-{idx}")),
            );
        }
    }

    // Concurrency & throttle controls
    let conc_field = ui::field(
        cx,
        "intruder-concurrency",
        "Concurrency",
        s.concurrency_text.clone(),
    )
    .on_change(|app: &mut App, _, v| {
        app.intruder.concurrency_text = v.clone();
        app.intruder.pool.concurrency = clamp_usize(&v, 1, MAX_INTRUDER_CONCURRENCY, 1);
    })
    .build(cx)
    .w(88.0);

    let delay_field = ui::field(cx, "intruder-delay", "Delay (ms)", s.delay_text.clone())
        .on_change(|app: &mut App, _, v| {
            app.intruder.delay_text = v.clone();
            app.intruder.pool.delay_ms = clamp_u64(&v, 0, 600_000, 0);
        })
        .build(cx)
        .w(96.0);

    let jitter_field = ui::field(cx, "intruder-jitter", "Jitter (ms)", s.jitter_text.clone())
        .on_change(|app: &mut App, _, v| {
            app.intruder.jitter_text = v.clone();
            app.intruder.pool.jitter_ms = clamp_u64(&v, 0, 600_000, 0);
        })
        .build(cx)
        .w(96.0);

    let max_req_field = ui::field(
        cx,
        "intruder-max-requests",
        "Max requests",
        s.max_requests_text.clone(),
    )
    .on_change(|app: &mut App, _, v| {
        app.intruder.max_requests_text = v.clone();
        app.intruder.max_requests = clamp_usize(&v, 1, MAX_INTRUDER_REQUESTS, 500);
        recompute_preview(app);
    })
    .build(cx)
    .w(104.0);

    let retries_field = ui::field(cx, "intruder-retries", "Retries", s.retries_text.clone())
        .on_change(|app: &mut App, _, v| {
            app.intruder.retries_text = v.clone();
            app.intruder.pool.retries = clamp_u8(&v, 0, 5, 0);
        })
        .build(cx)
        .w(76.0);

    let throttle_field = ui::field(
        cx,
        "intruder-throttle-statuses",
        "Throttle on status",
        s.throttle_text.clone(),
    )
    .placeholder("429, 503")
    .on_change(|app: &mut App, _, v| {
        app.intruder.throttle_text = v.clone();
        app.intruder.pool.throttle_statuses = parse_throttle_list(&v);
    })
    .build(cx)
    .w(128.0);

    let baseline_check = row().h(tk.control_h).align(Align::Center).child(
        Checkbox::new("intruder-send-baseline", "Send baseline request first")
            .state(s.send_baseline)
            .on_change(|app: &mut App, _, c| app.intruder.send_baseline = c.is_on())
            .build(cx),
    );

    let pool_controls = wrap_row()
        .key("intruder-pool-controls")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(named(cx, "Concurrency", conc_field))
        .child(named(cx, "Delay (ms)", delay_field))
        .child(named(cx, "Jitter (ms)", jitter_field))
        .child(named(cx, "Max requests", max_req_field))
        .child(named(cx, "Retries", retries_field))
        .child(named(cx, "Throttle status", throttle_field))
        .child(baseline_check);

    let mut out = col()
        .key("intruder-positions")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .gap(space::XS)
                .child(top_row)
                .child(role::caption(t, desc).tooltip(desc).min_w(0.0)),
        )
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
                .pad_xy(tk.inset, space::XS)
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

    let mut body = out
        .child(marker_bar)
        .child(ui::divider(t))
        .child(col().w_full().grow(1.0).h(0.0).child(editor));

    if s.preview.as_ref().is_some_and(|p| !p.positions.is_empty()) {
        body = body.child(ui::divider(t)).child(positions_strip);
    }

    body.child(ui::divider(t))
        .child(ui::section_header(
            cx,
            "intruder-pool-head",
            "Concurrency & throttling",
            [ui::tag(
                cx,
                format!("Mode: {}", mode_label(s.mode)),
                Tone::Neutral,
            )],
        ))
        .child(pool_controls)
}

fn mode_label(mode: IntruderMode) -> &'static str {
    MODES
        .iter()
        .find(|(m, _)| *m == mode)
        .map_or("Sniper", |(_, l)| l)
}

//! The Rendering section: frame rate cap, VSync, frame queue depth, backend preference,
//! typography/rasterization controls, surface adjustments, cursor/scroll tuning, and debug overlays.

use weft::kit::Tone;
use weft::{Builtin, Cx, El};

use super::page::{self, Group, Named, Row, Stepper, footer, nudge, status_text};
use super::prefs::{load_kv_json, save_kv_json};
use crate::App;
use crate::shell::rendering::{
    CELL_WIDTH_PCT_RANGE, CONTRAST_PCT_RANGE, CursorShape, FrameRateCap, GAMMA_PCT_RANGE,
    GLASS_FROST_RANGE, LINE_HEIGHT_PCT_RANGE, MAX_FRAMES_QUEUED_RANGE, MediaEmulation,
    PANE_OPACITY_RANGE, RENDERING_PREFS_KV, RendererBackend, RenderingPrefs, SATURATION_PCT_RANGE,
    SCROLL_SPEED_PCT_RANGE, THICKENING_RANGE,
};
use crate::ui::{self, Kind, Size};

#[derive(Debug, Default)]
pub(super) struct RenderingSettingsState {
    pub loaded: bool,
    pub prefs: RenderingPrefs,
    pub saved: Option<RenderingPrefs>,
    pub saving: bool,
}

impl RenderingSettingsState {
    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

pub(super) fn load(app: &mut App) {
    if app.scope.rendering.loaded {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.scope.rendering.loaded = true;
        app.scope.rendering.saved = Some(app.scope.rendering.prefs.clone());
        return;
    };
    app.scope.rendering.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                Ok::<_, String>(
                    load_kv_json::<RenderingPrefs>(&host.store, RENDERING_PREFS_KV)?.normalized(),
                )
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(prefs) => {
                app.shell.rendering_prefs = prefs.clone();
                app.scope.rendering.prefs = prefs.clone();
                app.scope.rendering.saved = Some(prefs);
            }
            Err(e) => app.toast(Tone::Danger, format!("Rendering settings: {e}")),
        },
    );
}

fn save(app: &mut App) {
    if app.scope.rendering.saving {
        return;
    }
    let prefs = app.scope.rendering.prefs.clone().normalized();
    app.scope.rendering.prefs = prefs.clone();
    app.shell.rendering_prefs = prefs.clone();
    let Some(host) = app.host.clone() else {
        app.scope.rendering.saved = Some(prefs);
        return;
    };
    app.scope.rendering.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_kv_json(&host.store, RENDERING_PREFS_KV, &prefs)?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.rendering.saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.rendering.saved = Some(prefs);
                    app.toast(Tone::Success, "Rendering settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Rendering settings not saved: {e}")),
            }
        },
    );
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group> {
    let p = &app.scope.rendering.prefs;
    let d = RenderingPrefs::default();

    let queued = Stepper {
        base: "render-frames-queued",
        shown: format!("{}", p.max_frames_queued),
        can_down: p.max_frames_queued > MAX_FRAMES_QUEUED_RANGE.0,
        can_up: p.max_frames_queued < MAX_FRAMES_QUEUED_RANGE.1,
        is_default: p.max_frames_queued == d.max_frames_queued,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.max_frames_queued,
                false,
                1,
                MAX_FRAMES_QUEUED_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.max_frames_queued,
                true,
                1,
                MAX_FRAMES_QUEUED_RANGE,
            )
        },
        |s, _| {
            s.scope.rendering.prefs.max_frames_queued = RenderingPrefs::default().max_frames_queued
        },
    );

    let line_h = Stepper {
        base: "render-line-height",
        shown: format!("{}%", p.line_height_pct),
        can_down: p.line_height_pct > LINE_HEIGHT_PCT_RANGE.0,
        can_up: p.line_height_pct < LINE_HEIGHT_PCT_RANGE.1,
        is_default: p.line_height_pct == d.line_height_pct,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.line_height_pct,
                false,
                5,
                LINE_HEIGHT_PCT_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.line_height_pct,
                true,
                5,
                LINE_HEIGHT_PCT_RANGE,
            )
        },
        |s, _| s.scope.rendering.prefs.line_height_pct = RenderingPrefs::default().line_height_pct,
    );

    let cell_w = Stepper {
        base: "render-cell-width",
        shown: format!("{}%", p.cell_width_pct),
        can_down: p.cell_width_pct > CELL_WIDTH_PCT_RANGE.0,
        can_up: p.cell_width_pct < CELL_WIDTH_PCT_RANGE.1,
        is_default: p.cell_width_pct == d.cell_width_pct,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.cell_width_pct,
                false,
                5,
                CELL_WIDTH_PCT_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.cell_width_pct,
                true,
                5,
                CELL_WIDTH_PCT_RANGE,
            )
        },
        |s, _| s.scope.rendering.prefs.cell_width_pct = RenderingPrefs::default().cell_width_pct,
    );

    let thicken_str = Stepper {
        base: "render-thicken-strength",
        shown: format!("{}%", p.thickening_strength),
        can_down: p.thickening_strength > THICKENING_RANGE.0,
        can_up: p.thickening_strength < THICKENING_RANGE.1,
        is_default: p.thickening_strength == d.thickening_strength,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.thickening_strength,
                false,
                10,
                THICKENING_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.thickening_strength,
                true,
                10,
                THICKENING_RANGE,
            )
        },
        |s, _| {
            s.scope.rendering.prefs.thickening_strength =
                RenderingPrefs::default().thickening_strength
        },
    );

    let opacity = Stepper {
        base: "render-opacity",
        shown: format!("{}%", p.pane_opacity_pct),
        can_down: p.pane_opacity_pct > PANE_OPACITY_RANGE.0,
        can_up: p.pane_opacity_pct < PANE_OPACITY_RANGE.1,
        is_default: p.pane_opacity_pct == d.pane_opacity_pct,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.pane_opacity_pct,
                false,
                5,
                PANE_OPACITY_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.pane_opacity_pct,
                true,
                5,
                PANE_OPACITY_RANGE,
            )
        },
        |s, _| {
            s.scope.rendering.prefs.pane_opacity_pct = RenderingPrefs::default().pane_opacity_pct
        },
    );

    let frost = Stepper {
        base: "render-frost",
        shown: format!("{}%", p.glass_frost_pct),
        can_down: p.glass_frost_pct > GLASS_FROST_RANGE.0,
        can_up: p.glass_frost_pct < GLASS_FROST_RANGE.1,
        is_default: p.glass_frost_pct == d.glass_frost_pct,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.glass_frost_pct,
                false,
                10,
                GLASS_FROST_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.glass_frost_pct,
                true,
                10,
                GLASS_FROST_RANGE,
            )
        },
        |s, _| s.scope.rendering.prefs.glass_frost_pct = RenderingPrefs::default().glass_frost_pct,
    );

    let contrast = Stepper {
        base: "render-contrast",
        shown: format!("{}%", p.contrast_pct),
        can_down: p.contrast_pct > CONTRAST_PCT_RANGE.0,
        can_up: p.contrast_pct < CONTRAST_PCT_RANGE.1,
        is_default: p.contrast_pct == d.contrast_pct,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.contrast_pct,
                false,
                5,
                CONTRAST_PCT_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.contrast_pct,
                true,
                5,
                CONTRAST_PCT_RANGE,
            )
        },
        |s, _| s.scope.rendering.prefs.contrast_pct = RenderingPrefs::default().contrast_pct,
    );

    let saturation = Stepper {
        base: "render-saturation",
        shown: format!("{}%", p.saturation_pct),
        can_down: p.saturation_pct > SATURATION_PCT_RANGE.0,
        can_up: p.saturation_pct < SATURATION_PCT_RANGE.1,
        is_default: p.saturation_pct == d.saturation_pct,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.saturation_pct,
                false,
                5,
                SATURATION_PCT_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.saturation_pct,
                true,
                5,
                SATURATION_PCT_RANGE,
            )
        },
        |s, _| s.scope.rendering.prefs.saturation_pct = RenderingPrefs::default().saturation_pct,
    );

    let gamma = Stepper {
        base: "render-gamma",
        shown: format!("{}%", p.gamma_pct),
        can_down: p.gamma_pct > GAMMA_PCT_RANGE.0,
        can_up: p.gamma_pct < GAMMA_PCT_RANGE.1,
        is_default: p.gamma_pct == d.gamma_pct,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.gamma_pct,
                false,
                5,
                GAMMA_PCT_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.gamma_pct,
                true,
                5,
                GAMMA_PCT_RANGE,
            )
        },
        |s, _| s.scope.rendering.prefs.gamma_pct = RenderingPrefs::default().gamma_pct,
    );

    let scroll_speed = Stepper {
        base: "render-scroll-speed",
        shown: format!("{}%", p.scroll_speed_pct),
        can_down: p.scroll_speed_pct > SCROLL_SPEED_PCT_RANGE.0,
        can_up: p.scroll_speed_pct < SCROLL_SPEED_PCT_RANGE.1,
        is_default: p.scroll_speed_pct == d.scroll_speed_pct,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.scroll_speed_pct,
                false,
                25,
                SCROLL_SPEED_PCT_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.rendering.prefs.scroll_speed_pct,
                true,
                25,
                SCROLL_SPEED_PCT_RANGE,
            )
        },
        |s, _| {
            s.scope.rendering.prefs.scroll_speed_pct = RenderingPrefs::default().scroll_speed_pct
        },
    );

    let pipeline = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "render-fps-cap",
                label: "Frame rate limit",
                help: "Cap rendered frames per second to reduce power draw on battery.",
            },
            &FrameRateCap::ALL.map(|c| (c, c.label())),
            p.frame_rate_cap,
            |s, _, v| s.scope.rendering.prefs.frame_rate_cap = v,
        ),
        page::switch(
            cx,
            "render-vsync",
            "VSync",
            "Synchronize frame presentation with the display's refresh cycle.",
            p.vsync,
            |s, _, on| s.scope.rendering.prefs.vsync = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-queued",
            "Frames queued",
            "Number of frames the GPU may prepare ahead of presentation (lower reduces input latency).",
            queued,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "render-backend",
                label: "Renderer backend",
                help: "Graphics API used to draw windows. Takes effect on next launch.",
            },
            &RendererBackend::ALL.map(|b| (b, b.label())),
            p.backend,
            |s, _, v| s.scope.rendering.prefs.backend = v,
        ),
        page::switch(
            cx,
            "render-aa",
            "Anti-aliasing",
            "Smooth edges on shapes, borders, and strokes.",
            p.anti_aliasing,
            |s, _, on| s.scope.rendering.prefs.anti_aliasing = on,
        ),
    ];

    let typography = vec![
        Row::auto(
            cx,
            size,
            "settings-row-render-code-font",
            "Code font family",
            "Monospace font used for terminals, editors, and disassembly (blank uses default).",
            ui::field(
                cx,
                "settings-render-code-font",
                "Code font",
                p.code_font_family.clone(),
            )
            .placeholder("JetBrains Mono")
            .on_change(|s: &mut App, _, v| s.scope.rendering.prefs.code_font_family = v)
            .build(cx)
            .w(200.0),
        ),
        page::switch(
            cx,
            "render-ligatures",
            "Font ligatures",
            "Render programming ligatures in editors and terminals when supported by the font.",
            p.font_ligatures,
            |s, _, on| s.scope.rendering.prefs.font_ligatures = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-line-height",
            "Line height",
            "Vertical line spacing multiplier for code and terminal rows.",
            line_h,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-cell-width",
            "Cell width",
            "Horizontal glyph cell width scale in monospace grids.",
            cell_w,
        ),
        page::switch(
            cx,
            "render-thicken",
            "Thicken text",
            "Increase glyph stroke weight for higher legibility on dark backgrounds.",
            p.thicken_text,
            |s, _, on| s.scope.rendering.prefs.thicken_text = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-thicken-strength",
            "Thickening strength",
            "How strongly strokes are thickened when Thicken text is enabled.",
            thicken_str,
        ),
        page::switch(
            cx,
            "render-snap-pixels",
            "Snap text to pixels",
            "Align every glyph baseline to whole device pixels for crisp text.",
            p.snap_text_to_pixels,
            |s, _, on| s.scope.rendering.prefs.snap_text_to_pixels = on,
        ),
    ];

    let surfaces = vec![
        Row::auto(
            cx,
            size,
            "settings-row-render-opacity",
            "Pane opacity",
            "How opaque pane backgrounds are behind text and tables.",
            opacity,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-frost",
            "Surface frost blur",
            "Backdrop blur strength on menus, popovers, and translucent panes.",
            frost,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-contrast",
            "Contrast",
            "Global display contrast adjustment.",
            contrast,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-saturation",
            "Saturation",
            "Global display color saturation adjustment.",
            saturation,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-gamma",
            "Gamma",
            "Gamma curve adjustment for mid-tone legibility.",
            gamma,
        ),
    ];

    let cursor_scroll = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "render-cursor-shape",
                label: "Cursor shape",
                help: "Default cursor geometry in terminal and code editors.",
            },
            &CursorShape::ALL.map(|c| (c, c.label())),
            p.cursor_shape,
            |s, _, v| s.scope.rendering.prefs.cursor_shape = v,
        ),
        page::switch(
            cx,
            "render-cursor-blink",
            "Cursor blink",
            "Blink the cursor while a terminal or editor holds focus.",
            p.cursor_blink,
            |s, _, on| s.scope.rendering.prefs.cursor_blink = on,
        ),
        page::switch(
            cx,
            "render-smooth-blink",
            "Smooth cursor blink",
            "Fade the cursor smoothly instead of hard on/off toggling.",
            p.smooth_blink,
            |s, _, on| s.scope.rendering.prefs.smooth_blink = on,
        ),
        page::switch(
            cx,
            "render-smooth-scroll",
            "Smooth scrolling",
            "Ease mouse-wheel and trackpad scroll steps across lists and terminals.",
            p.smooth_scrolling,
            |s, _, on| s.scope.rendering.prefs.smooth_scrolling = on,
        ),
        page::switch(
            cx,
            "render-elastic",
            "Elastic overscroll",
            "Stretch and spring back when scrolling past the top or bottom edge.",
            p.elastic_overscroll,
            |s, _, on| s.scope.rendering.prefs.elastic_overscroll = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-scroll-speed",
            "Scroll speed",
            "Multiplier applied to wheel and trackpad scroll distances.",
            scroll_speed,
        ),
    ];

    let debug_overlays = vec![
        page::switch(
            cx,
            "render-hud-stats",
            "Frame rendering stats overlay",
            "Show live frame rate and frame time in the top-right corner of the window.",
            p.show_frame_stats_hud,
            |s, _, on| s.scope.rendering.prefs.show_frame_stats_hud = on,
        ),
        page::switch(
            cx,
            "render-paint-flash",
            "Paint flashing",
            "Flash green over elements that were restyled or repainted on a frame.",
            p.paint_flashing,
            |s, _, on| s.scope.rendering.prefs.paint_flashing = on,
        ),
        page::switch(
            cx,
            "render-layout-flash",
            "Layout flashing",
            "Flash blue over boxes whose layout pass re-ran on a frame.",
            p.layout_flashing,
            |s, _, on| s.scope.rendering.prefs.layout_flashing = on,
        ),
        page::switch(
            cx,
            "render-layer-borders",
            "Layer borders",
            "Outline active compositing layers to inspect overdraw.",
            p.layer_borders,
            |s, _, on| s.scope.rendering.prefs.layer_borders = on,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "render-emulate-media",
                label: "Emulate media feature",
                help: "Override color scheme, reduced-motion, or high-contrast queries for testing.",
            },
            &MediaEmulation::ALL.map(|m| (m, m.label())),
            p.emulate_media,
            |s, _, v| s.scope.rendering.prefs.emulate_media = v,
        ),
    ];

    vec![
        Group::new("Frame and GPU pipeline", pipeline),
        Group::new("Typography and rasterization", typography),
        Group::new("Surfaces and color", surfaces),
        Group::new("Cursor and scrolling", cursor_scroll),
        Group::new("Debug overlays and emulation", debug_overlays),
    ]
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let st = &app.scope.rendering;
    let dirty = st.dirty();
    let has_custom = st.prefs != RenderingPrefs::default();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-rendering-status",
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-rendering-reset",
                "Reset rendering",
                Kind::Quiet,
            )
            .icon(Builtin::Refresh)
            .disabled(!has_custom)
            .on_press(|s: &mut App, _| s.scope.rendering.prefs = RenderingPrefs::default())
            .build(cx),
            ui::button(cx, "settings-rendering-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .loading(st.saving)
                .on_press(|s: &mut App, _| save(s))
                .build(cx),
        ],
    ))
}

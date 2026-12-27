//! The Rendering section: frame rate cap, VSync, frame queue depth, backend preference,
//! typography/rasterization controls, surface adjustments, cursor/scroll tuning, and debug overlays.

use weft::kit::Tone;
use weft::{Cx, El};

use crate::App;
use crate::shell::rendering::{
    CELL_WIDTH_PCT_RANGE, CONTRAST_PCT_RANGE, CursorShape, FrameRateCap, GAMMA_PCT_RANGE,
    GLASS_FROST_RANGE, GROUP, LINE_HEIGHT_PCT_RANGE, MediaEmulation, PANE_OPACITY_RANGE,
    RenderingPrefs, SATURATION_PCT_RANGE, SCROLL_SPEED_PCT_RANGE,
};
use settings_ui::page::{self, Group, Named, Row, Stepper, nudge};
use ui::{self, Kind, Size};

#[derive(Debug, Default)]
pub(super) struct RenderingSettingsState {
    pub prefs: RenderingPrefs,
    pub saved: Option<RenderingPrefs>,
}

impl RenderingSettingsState {
    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

/// Start the draft from what the settings file says, once.
pub(super) fn load(app: &mut App) {
    if app.scope.rendering.saved.is_some() {
        return;
    }
    let prefs = app.shell.rendering_prefs.clone();
    app.scope.rendering.prefs = prefs.clone();
    app.scope.rendering.saved = Some(prefs);
}

pub(super) fn save(app: &mut App, act: &mut weft::Act) {
    let prefs = app.scope.rendering.prefs.clone().normalized();
    if !app.save_setting(GROUP, &prefs) {
        return;
    }
    app.scope.rendering.prefs = prefs.clone();
    app.shell.rendering_prefs = prefs.clone();
    app.apply_rendering(act);
    app.scope.rendering.saved = Some(prefs);
    app.toast(
        Tone::Success,
        app.text("settings.rendering.rendering_settings_saved"),
    );
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let p = &app.scope.rendering.prefs;
    let d = RenderingPrefs::default();

    let line_h = Stepper {
        base: "render-line-height",
        shown: format!("{}%", p.line_height_pct),
        can_down: p.line_height_pct > LINE_HEIGHT_PCT_RANGE.0,
        can_up: p.line_height_pct < LINE_HEIGHT_PCT_RANGE.1,
        is_default: p.line_height_pct == d.line_height_pct,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.line_height_pct,
                false,
                5,
                LINE_HEIGHT_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.line_height_pct,
                true,
                5,
                LINE_HEIGHT_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.rendering.prefs.line_height_pct = RenderingPrefs::default().line_height_pct
        },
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
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.cell_width_pct,
                false,
                5,
                CELL_WIDTH_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.cell_width_pct,
                true,
                5,
                CELL_WIDTH_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.rendering.prefs.cell_width_pct = RenderingPrefs::default().cell_width_pct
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
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.pane_opacity_pct,
                false,
                5,
                PANE_OPACITY_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.pane_opacity_pct,
                true,
                5,
                PANE_OPACITY_RANGE,
            )
        },
        |s: &mut App, _| {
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
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.glass_frost_pct,
                false,
                10,
                GLASS_FROST_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.glass_frost_pct,
                true,
                10,
                GLASS_FROST_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.rendering.prefs.glass_frost_pct = RenderingPrefs::default().glass_frost_pct
        },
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
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.contrast_pct,
                false,
                5,
                CONTRAST_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.contrast_pct,
                true,
                5,
                CONTRAST_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.rendering.prefs.contrast_pct = RenderingPrefs::default().contrast_pct
        },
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
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.saturation_pct,
                false,
                5,
                SATURATION_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.saturation_pct,
                true,
                5,
                SATURATION_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.rendering.prefs.saturation_pct = RenderingPrefs::default().saturation_pct
        },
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
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.gamma_pct,
                false,
                5,
                GAMMA_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.gamma_pct,
                true,
                5,
                GAMMA_PCT_RANGE,
            )
        },
        |s: &mut App, _| s.scope.rendering.prefs.gamma_pct = RenderingPrefs::default().gamma_pct,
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
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.scroll_speed_pct,
                false,
                25,
                SCROLL_SPEED_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.rendering.prefs.scroll_speed_pct,
                true,
                25,
                SCROLL_SPEED_PCT_RANGE,
            )
        },
        |s: &mut App, _| {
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
                label: cx.text("settings.rendering.frame_rate_limit"),
                help: cx.text("settings.rendering.cap_rendered_frames_per_second"),
            },
            &FrameRateCap::ALL.map(|c| (c, super::word(cx, c.label()))),
            p.frame_rate_cap,
            |s: &mut App, _, v| s.scope.rendering.prefs.frame_rate_cap = v,
        ),
        page::switch(
            cx,
            "render-vsync",
            cx.text("settings.rendering.vsync"),
            cx.text("settings.rendering.synchronize_frame_presentation_with"),
            p.vsync,
            |s: &mut App, _, on| s.scope.rendering.prefs.vsync = on,
        ),
    ];

    let typography = vec![
        Row::auto(
            cx,
            size,
            "settings-row-render-code-font",
            cx.text("settings.rendering.code_font_family"),
            cx.text("settings.rendering.monospace_font_used_for_terminals"),
            ui::field(
                cx,
                "settings-render-code-font",
                cx.text("settings.rendering.code_font"),
                p.code_font_family.clone(),
            )
            .placeholder(cx.text("settings.rendering.jetbrains_mono"))
            .on_change(|s: &mut App, _, v| s.scope.rendering.prefs.code_font_family = v)
            .build(cx)
            .w(200.0),
        ),
        page::switch(
            cx,
            "render-ligatures",
            cx.text("settings.rendering.font_ligatures"),
            cx.text("settings.rendering.render_programming_ligatures_in_edit"),
            p.font_ligatures,
            |s: &mut App, _, on| s.scope.rendering.prefs.font_ligatures = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-line-height",
            cx.text("settings.rendering.line_height"),
            cx.text("settings.rendering.vertical_line_spacing_multiplier_for"),
            line_h,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-cell-width",
            cx.text("settings.rendering.cell_width"),
            cx.text("settings.rendering.horizontal_glyph_cell_width_scale"),
            cell_w,
        ),
    ];

    let surfaces = vec![
        Row::auto(
            cx,
            size,
            "settings-row-render-opacity",
            cx.text("settings.rendering.pane_opacity"),
            cx.text("settings.rendering.how_opaque_pane_backgrounds_are"),
            opacity,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-frost",
            cx.text("settings.rendering.surface_frost_blur"),
            cx.text("settings.rendering.backdrop_blur_strength_on_menus"),
            frost,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-contrast",
            cx.text("settings.rendering.contrast"),
            cx.text("settings.rendering.global_display_contrast_adjustment"),
            contrast,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-saturation",
            cx.text("settings.rendering.saturation"),
            cx.text("settings.rendering.global_display_color_saturation_adju"),
            saturation,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-gamma",
            cx.text("settings.rendering.gamma"),
            cx.text("settings.rendering.gamma_curve_adjustment_for_mid"),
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
                label: cx.text("settings.rendering.cursor_shape"),
                help: cx.text("settings.rendering.default_cursor_geometry_in_terminal"),
            },
            &CursorShape::ALL.map(|c| (c, super::word(cx, c.label()))),
            p.cursor_shape,
            |s: &mut App, _, v| s.scope.rendering.prefs.cursor_shape = v,
        ),
        page::switch(
            cx,
            "render-cursor-blink",
            cx.text("settings.rendering.cursor_blink"),
            cx.text("settings.rendering.blink_cursor_while_terminal_or"),
            p.cursor_blink,
            |s: &mut App, _, on| s.scope.rendering.prefs.cursor_blink = on,
        ),
        page::switch(
            cx,
            "render-smooth-blink",
            cx.text("settings.rendering.smooth_cursor_blink"),
            cx.text("settings.rendering.fade_cursor_smoothly_instead_of"),
            p.smooth_blink,
            |s: &mut App, _, on| s.scope.rendering.prefs.smooth_blink = on,
        ),
        page::switch(
            cx,
            "render-smooth-scroll",
            cx.text("settings.rendering.smooth_scrolling"),
            cx.text("settings.rendering.ease_mouse_wheel_and_trackpad"),
            p.smooth_scrolling,
            |s: &mut App, _, on| s.scope.rendering.prefs.smooth_scrolling = on,
        ),
        page::switch(
            cx,
            "render-elastic",
            cx.text("settings.rendering.elastic_overscroll"),
            cx.text("settings.rendering.stretch_and_spring_back_when"),
            p.elastic_overscroll,
            |s: &mut App, _, on| s.scope.rendering.prefs.elastic_overscroll = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-render-scroll-speed",
            cx.text("settings.rendering.scroll_speed"),
            cx.text("settings.rendering.multiplier_applied_to_wheel_and"),
            scroll_speed,
        ),
    ];

    let debug_overlays = vec![
        page::switch(
            cx,
            "render-hud-stats",
            cx.text("settings.rendering.frame_rendering_stats_overlay"),
            cx.text("settings.rendering.show_live_frame_rate_and"),
            p.show_frame_stats_hud,
            |s: &mut App, _, on| s.scope.rendering.prefs.show_frame_stats_hud = on,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "render-emulate-media",
                label: cx.text("settings.rendering.emulate_media_feature"),
                help: cx.text("settings.rendering.override_color_scheme_or_reduced"),
            },
            &MediaEmulation::ALL.map(|m| (m, super::word(cx, m.label()))),
            p.emulate_media,
            |s: &mut App, _, v| s.scope.rendering.prefs.emulate_media = v,
        ),
    ];

    vec![
        Group::new(
            cx.text("settings.rendering.frame_and_gpu_pipeline"),
            pipeline,
        ),
        Group::new(
            cx.text("settings.rendering.typography_and_rasterization"),
            typography,
        ),
        Group::new(cx.text("settings.rendering.surfaces_and_color"), surfaces),
        Group::new(
            cx.text("settings.rendering.cursor_and_scrolling"),
            cursor_scroll,
        ),
        Group::new(
            cx.text("settings.rendering.debug_overlays_and_emulation"),
            debug_overlays,
        ),
    ]
}

/// Whether the draft differs from what is saved.
pub(super) fn dirty(app: &App) -> bool {
    app.scope.rendering.dirty()
}

/// Puts the draft back at the defaults; Save keeps them.
pub(super) fn reset_button(app: &App, cx: &Cx) -> Option<El<App>> {
    (app.scope.rendering.prefs != RenderingPrefs::default()).then(|| {
        ui::button(
            cx,
            "settings-rendering-reset",
            cx.text("settings.rendering.reset_rendering"),
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| s.scope.rendering.prefs = RenderingPrefs::default())
        .build(cx)
    })
}

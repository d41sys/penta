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
    app.toast(Tone::Success, "Rendering settings saved.");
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
                label: "Frame rate limit",
                help: "Cap rendered frames per second to reduce power draw on battery.",
            },
            &FrameRateCap::ALL.map(|c| (c, c.label())),
            p.frame_rate_cap,
            |s: &mut App, _, v| s.scope.rendering.prefs.frame_rate_cap = v,
        ),
        page::switch(
            cx,
            "render-vsync",
            "VSync",
            "Synchronize frame presentation with the display's refresh cycle.",
            p.vsync,
            |s: &mut App, _, on| s.scope.rendering.prefs.vsync = on,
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
            |s: &mut App, _, on| s.scope.rendering.prefs.font_ligatures = on,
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
            |s: &mut App, _, v| s.scope.rendering.prefs.cursor_shape = v,
        ),
        page::switch(
            cx,
            "render-cursor-blink",
            "Cursor blink",
            "Blink the cursor while a terminal or editor holds focus.",
            p.cursor_blink,
            |s: &mut App, _, on| s.scope.rendering.prefs.cursor_blink = on,
        ),
        page::switch(
            cx,
            "render-smooth-blink",
            "Smooth cursor blink",
            "Fade the cursor smoothly instead of hard on/off toggling.",
            p.smooth_blink,
            |s: &mut App, _, on| s.scope.rendering.prefs.smooth_blink = on,
        ),
        page::switch(
            cx,
            "render-smooth-scroll",
            "Smooth scrolling",
            "Ease mouse-wheel and trackpad scroll steps across lists and terminals.",
            p.smooth_scrolling,
            |s: &mut App, _, on| s.scope.rendering.prefs.smooth_scrolling = on,
        ),
        page::switch(
            cx,
            "render-elastic",
            "Elastic overscroll",
            "Stretch and spring back when scrolling past the top or bottom edge.",
            p.elastic_overscroll,
            |s: &mut App, _, on| s.scope.rendering.prefs.elastic_overscroll = on,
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
            |s: &mut App, _, on| s.scope.rendering.prefs.show_frame_stats_hud = on,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "render-emulate-media",
                label: "Emulate media feature",
                help: "Override color scheme or reduced-motion queries immediately.",
            },
            &MediaEmulation::ALL.map(|m| (m, m.label())),
            p.emulate_media,
            |s: &mut App, _, v| s.scope.rendering.prefs.emulate_media = v,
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

/// Whether the draft differs from what is saved.
pub(super) fn dirty(app: &App) -> bool {
    app.scope.rendering.dirty()
}

/// Puts the draft back at the defaults; Save keeps them.
pub(super) fn reset_button(app: &App, cx: &Cx) -> El<App> {
    ui::button(
        cx,
        "settings-rendering-reset",
        "Reset rendering",
        Kind::Quiet,
    )
    .disabled(app.scope.rendering.prefs == RenderingPrefs::default())
    .on_press(|s: &mut App, _| s.scope.rendering.prefs = RenderingPrefs::default())
    .build(cx)
}

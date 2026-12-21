//! The Appearance section: how the window looks and moves (each change applies at once and is
//! saved with the settings file), then the Layout and Rendering rows, whose drafts are kept
//! until Save.

use weft::{Act, Align, Cx, El, Justify, Role, el, row};

use super::{change, layout, rendering};
use crate::App;
use crate::shell::appearance::{
    Appearance, CORNERS, DENSITIES, EDGE_GAP, EDGE_GAP_RANGE, MotionPref, PANE_GAP, PANE_GAP_RANGE,
    PaneHeaders, TabsPlace, ThemePref,
};
use settings_ui::page::{self, Group, Named, Row, Stepper};
use ui::theme::{Accent, BASE_FONT_SIZE, FONT_SIZE_RANGE};
use ui::{self, Kind, Parts, Size, Tokens, space};

fn swatches(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let now = app.shell.appearance.look.accent;
    // A swatch's ring is a control's height less the gap round the dot inside it.
    let ring_d = tk.control_h - space::XS;
    let dot_d = ring_d - space::SM;
    let mut r = row()
        .key("settings-accent")
        .role(Role::RadioGroup)
        .label(cx.text("settings.appearance.accent_color"))
        .h(tk.control_h)
        .gap(space::XS)
        .align(Align::Center);
    for accent in Accent::ALL {
        let on = accent == now;
        let mut ring = el()
            .key(format!("settings-accent-{}", accent.id()))
            .role(Role::Radio)
            .label(cx.text(accent_key(accent)))
            .selected(on)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .tooltip(cx.text(accent_key(accent)))
            .size(ring_d, ring_d)
            .radius(ring_d / 2.0)
            .align(Align::Center)
            .justify(Justify::Center)
            .on_press_with(move |s: &mut App, a| change(s, a, |ap| ap.look.accent = accent))
            .child(
                el().size(dot_d, dot_d)
                    .radius(dot_d / 2.0)
                    .fill(accent.swatch()),
            );
        if on {
            ring = ring.border(2.0, t.colors.text_strong);
        }
        r = r.child(ring);
    }
    r
}

/// A row that steps a whole number of px: Minus and Plus move it by `by` inside `range`, and
/// Default puts it back.
fn px_row(
    cx: &Cx,
    size: Size,
    name: Named,
    now: u8,
    default: u8,
    range: (u8, u8),
    get: fn(&mut Appearance) -> &mut u8,
) -> Row<App> {
    let step = move |s: &mut App, a: &mut Act, up: bool| {
        change(s, a, |ap| {
            let v = get(ap);
            *v = if up {
                v.saturating_add(2).min(range.1)
            } else {
                v.saturating_sub(2).max(range.0)
            };
        });
    };
    let control = Stepper {
        base: name.base,
        shown: cx.format("settings.appearance.px", &[("now", &now)]),
        can_down: now > range.0,
        can_up: now < range.1,
        is_default: now == default,
    }
    .build(
        cx,
        move |s: &mut App, a| step(s, a, false),
        move |s: &mut App, a| step(s, a, true),
        move |s: &mut App, a| change(s, a, |ap| *get(ap) = default),
    );
    Row::auto(
        cx,
        size,
        &format!("settings-row-{}", name.base),
        name.label,
        name.help,
        control,
    )
}

fn font_size(app: &App, cx: &Cx, size: Size) -> Row<App> {
    let px = app.shell.appearance.look.font_size;
    let step = |s: &mut App, a: &mut Act, by: f32| {
        change(s, a, |ap| {
            ap.look.font_size =
                (ap.look.font_size + by).clamp(FONT_SIZE_RANGE.0, FONT_SIZE_RANGE.1);
        });
    };
    let control = Stepper {
        base: "font",
        shown: cx.format("settings.appearance.px_2", &[("px", &px)]),
        can_down: px > FONT_SIZE_RANGE.0,
        can_up: px < FONT_SIZE_RANGE.1,
        is_default: px == BASE_FONT_SIZE,
    }
    .build(
        cx,
        move |s: &mut App, a| step(s, a, -1.0),
        move |s: &mut App, a| step(s, a, 1.0),
        |s: &mut App, a| change(s, a, |ap| ap.look.font_size = BASE_FONT_SIZE),
    );
    Row::auto(
        cx,
        size,
        "settings-row-font",
        cx.text("settings.appearance.ui_font_size"),
        cx.text("settings.appearance.size_every_pane_bar_and"),
        control,
    )
}

/// The key of a part's name.
fn parts_key(parts: Parts) -> &'static str {
    match parts {
        Parts::Lines => "settings.appearance.parts_lines",
        Parts::Surfaces => "settings.appearance.parts_surfaces",
    }
}

/// The key of an accent's name.
fn accent_key(accent: Accent) -> &'static str {
    match accent {
        Accent::Cyan => "settings.appearance.accent_cyan",
        Accent::Cobalt => "settings.appearance.accent_cobalt",
        Accent::Emerald => "settings.appearance.accent_emerald",
        Accent::Amber => "settings.appearance.accent_amber",
        Accent::Rose => "settings.appearance.accent_rose",
        Accent::Mono => "settings.appearance.accent_mono",
    }
}

fn look_groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let a = app.shell.appearance;
    let themes: Vec<(ThemePref, &str)> = ThemePref::ALL
        .iter()
        .map(|p| (*p, cx.text(p.label())))
        .collect();
    let look = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "theme",
                label: cx.text("settings.appearance.theme"),
                help: cx.text("settings.appearance.light_or_dark_or_follow"),
            },
            &themes,
            a.theme,
            |s: &mut App, act, v| change(s, act, |ap| ap.theme = v),
        )
        .also(cx.text("settings.appearance.dark_mode_light_mode_night")),
        Row::auto(
            cx,
            size,
            "settings-row-accent",
            cx.text("settings.appearance.accent_color"),
            cx.text("settings.appearance.current_selection_focus_rings_and"),
            swatches(app, cx),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "parts",
                label: cx.text("settings.appearance.parts"),
                help: cx.text("settings.appearance.lines_regions_separated_by_lines"),
            },
            &Parts::ALL.map(|p| (p, cx.text(parts_key(p)))),
            a.look.parts,
            |s: &mut App, act, v| change(s, act, |ap| ap.look.parts = v),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "corners",
                label: cx.text("settings.appearance.corners"),
                help: cx.text("settings.appearance.how_round_panes_controls_and"),
            },
            &CORNERS.map(|(v, l)| (v, cx.text(l))),
            a.look.corners,
            |s: &mut App, act, v| change(s, act, |ap| ap.look.corners = v),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "density",
                label: cx.text("settings.appearance.density"),
                help: cx.text("settings.appearance.height_of_controls_and_room"),
            },
            &DENSITIES.map(|(v, l)| (v, cx.text(l))),
            a.look.density,
            |s: &mut App, act, v| change(s, act, |ap| ap.look.density = v),
        ),
    ];
    let type_and_motion = vec![
        font_size(app, cx, size),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "motion",
                label: cx.text("settings.appearance.motion"),
                help: cx.text("settings.appearance.reduced_swaps_movement_for_quick"),
            },
            &MotionPref::ALL.map(|m| (m, cx.text(m.label()))),
            a.motion,
            |s: &mut App, act, v| change(s, act, |ap| ap.motion = v),
        ),
    ];
    let panes = vec![
        px_row(
            cx,
            size,
            Named {
                base: "pane-gap",
                label: cx.text("settings.appearance.pane_gap"),
                help: cx.text("settings.appearance.room_between_two_panes"),
            },
            a.pane_gap,
            PANE_GAP,
            PANE_GAP_RANGE,
            |ap| &mut ap.pane_gap,
        ),
        px_row(
            cx,
            size,
            Named {
                base: "edge-gap",
                label: cx.text("settings.appearance.edge_gap"),
                help: cx.text("settings.appearance.room_between_panes_and_windows"),
            },
            a.edge_gap,
            EDGE_GAP,
            EDGE_GAP_RANGE,
            |ap| &mut ap.edge_gap,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "pane-headers",
                label: cx.text("settings.appearance.pane_headers"),
                help: cx.text("settings.appearance.when_pane_shows_its_title"),
            },
            &PaneHeaders::ALL.map(|h| (h, cx.text(h.label()))),
            a.pane_headers,
            |s: &mut App, act, v| change(s, act, |ap| ap.pane_headers = v),
        ),
        page::switch(
            cx,
            "dim-unfocused",
            cx.text("settings.appearance.dim_unfocused_panes"),
            cx.text("settings.appearance.fade_panes_that_do_not"),
            a.dim_unfocused,
            |s: &mut App, act, on| change(s, act, |ap| ap.dim_unfocused = on),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "tabs",
                label: cx.text("settings.appearance.tabs"),
                help: cx.text("settings.appearance.along_top_of_window_or"),
            },
            &[
                (TabsPlace::Top, cx.text("settings.appearance.top")),
                (TabsPlace::Side, cx.text("settings.appearance.side")),
            ],
            a.tabs,
            |s: &mut App, act, v| change(s, act, |ap| ap.tabs = v),
        ),
    ];
    let footer = [
        (
            "footer-path",
            cx.text("settings.appearance.workspace_folder"),
            cx.text("settings.appearance.open_workspaces_path"),
            a.footer.path,
        ),
        (
            "footer-branch",
            cx.text("settings.appearance.git_branch"),
            cx.text("settings.appearance.branch_of_workspaces_repository_when"),
            a.footer.branch,
        ),
        (
            "footer-memory",
            cx.text("settings.appearance.memory_in_use"),
            cx.text("settings.appearance.how_much_of_this_computers"),
            a.footer.memory,
        ),
        (
            "footer-proxy",
            cx.text("settings.appearance.proxy_state"),
            cx.text("settings.appearance.whether_recording_proxy_is_listening"),
            a.footer.proxy,
        ),
    ];
    let mut status = vec![page::switch(
        cx,
        "status-bar",
        cx.text("settings.appearance.status_bar"),
        cx.text("settings.appearance.bar_along_windows_bottom_edge"),
        a.status_bar,
        |s: &mut App, act, on| change(s, act, |ap| ap.status_bar = on),
    )];
    for (base, label, help, on) in footer {
        status.push(page::switch(
            cx,
            base,
            label,
            help,
            on,
            move |s: &mut App, act, on| {
                change(s, act, |ap| match base {
                    "footer-path" => ap.footer.path = on,
                    "footer-branch" => ap.footer.branch = on,
                    "footer-memory" => ap.footer.memory = on,
                    _ => ap.footer.proxy = on,
                })
            },
        ));
    }
    vec![
        Group::new(cx.text("settings.appearance.look"), look),
        Group::new(
            cx.text("settings.appearance.type_and_motion"),
            type_and_motion,
        ),
        Group::new(cx.text("settings.appearance.panes"), panes)
            .notes([cx.text("settings.appearance.gaps_apply_to_surfaces_look")]),
        Group::new(cx.text("settings.appearance.status_bar"), status)
            .notes([cx.text("settings.appearance.items_show_only_while_status")]),
    ]
}

/// `a` with this section's settings back at their defaults; the other sections' kept.
pub(super) fn reset(a: Appearance) -> Appearance {
    Appearance {
        restore_tabs: a.restore_tabs,
        language: a.language,
        chat_width: a.chat_width,
        terminal_text: a.terminal_text,
        ..Appearance::default()
    }
}

/// What the section has: the look, then the layout, then the rendering, each under its heading.
pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let part = |part: &str, groups: Vec<Group<App>>| {
        let part = part.to_string();
        groups.into_iter().map(move |g| g.part(part.clone()))
    };
    part(
        cx.text("settings.appearance.theme_and_typography"),
        look_groups(app, cx, size),
    )
    .chain(part(
        cx.text("settings.appearance.layout"),
        layout::groups(app, cx, size),
    ))
    .chain(part(
        cx.text("settings.appearance.rendering"),
        rendering::groups(app, cx, size),
    ))
    .collect()
}

/// Reads the drafts of the layout and rendering rows, once.
pub(super) fn load(app: &mut App) {
    layout::load(app);
    rendering::load(app);
}

/// Whether the layout or rendering draft differs from what is saved.
fn dirty(app: &App) -> bool {
    layout::dirty(app) || rendering::dirty(app)
}

/// The status, the three resets and the one Save that saves both drafts.
pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let a = app.shell.appearance;
    let dirty = dirty(app);
    Some(page::footer(
        cx,
        page::status_text(
            cx,
            "settings-status",
            if dirty {
                cx.text("settings.appearance.unsaved_changes")
            } else {
                cx.text("settings.appearance.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-reset",
                cx.text("settings.appearance.reset_appearance"),
                Kind::Quiet,
            )
            .disabled(a == reset(a))
            .on_press(|s: &mut App, act| change(s, act, |ap| *ap = reset(*ap)))
            .build(cx),
            layout::reset_button(app, cx),
            rendering::reset_button(app, cx),
            ui::button(
                cx,
                "settings-save",
                cx.text("settings.appearance.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .on_press(|s: &mut App, act| {
                if layout::dirty(s) {
                    layout::save(s);
                }
                if rendering::dirty(s) {
                    rendering::save(s, act);
                }
            })
            .build(cx),
        ],
    ))
}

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
        .label("Accent color")
        .h(tk.control_h)
        .gap(space::XS)
        .align(Align::Center);
    for accent in Accent::ALL {
        let on = accent == now;
        let mut ring = el()
            .key(format!("settings-accent-{}", accent.id()))
            .role(Role::Radio)
            .label(accent.label())
            .selected(on)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .tooltip(accent.label())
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
        shown: format!("{now} px"),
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
        shown: format!("{px} px"),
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
        "UI font size",
        "The size every pane, bar and popup draws its words at.",
        control,
    )
}

fn look_groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let a = app.shell.appearance;
    let themes: Vec<(ThemePref, &'static str)> =
        ThemePref::ALL.iter().map(|p| (*p, p.label())).collect();
    let look = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "theme",
                label: "Theme",
                help: "Light or dark, or follow macOS.",
            },
            &themes,
            a.theme,
            |s: &mut App, act, v| change(s, act, |ap| ap.theme = v),
        )
        .also("dark mode light mode night colour color scheme appearance"),
        Row::auto(
            cx,
            size,
            "settings-row-accent",
            "Accent color",
            "The current selection, focus rings and the primary action.",
            swatches(app, cx),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "parts",
                label: "Parts",
                help: "Lines: regions separated by lines. Surfaces: regions as tiles.",
            },
            &Parts::ALL.map(|p| (p, p.label())),
            a.look.parts,
            |s: &mut App, act, v| change(s, act, |ap| ap.look.parts = v),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "corners",
                label: "Corners",
                help: "How round panes, controls and tags are.",
            },
            &CORNERS,
            a.look.corners,
            |s: &mut App, act, v| change(s, act, |ap| ap.look.corners = v),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "density",
                label: "Density",
                help: "The height of controls and the room between them.",
            },
            &DENSITIES,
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
                label: "Motion",
                help: "Reduced swaps movement for a quick fade. System follows macOS.",
            },
            &MotionPref::ALL.map(|m| (m, m.label())),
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
                label: "Pane gap",
                help: "The room between two panes.",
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
                label: "Edge gap",
                help: "The room between the panes and the window's edge.",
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
                label: "Pane headers",
                help: "When a pane shows its title bar with its sections and actions.",
            },
            &PaneHeaders::ALL.map(|h| (h, h.label())),
            a.pane_headers,
            |s: &mut App, act, v| change(s, act, |ap| ap.pane_headers = v),
        ),
        page::switch(
            cx,
            "dim-unfocused",
            "Dim unfocused panes",
            "Fade the panes that do not hold the focus, while a tab has several.",
            a.dim_unfocused,
            |s: &mut App, act, on| change(s, act, |ap| ap.dim_unfocused = on),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "tabs",
                label: "Tabs",
                help: "Along the top of the window, or in a column at its left.",
            },
            &[(TabsPlace::Top, "Top"), (TabsPlace::Side, "Side")],
            a.tabs,
            |s: &mut App, act, v| change(s, act, |ap| ap.tabs = v),
        ),
    ];
    let footer = [
        (
            "footer-path",
            "Workspace folder",
            "The open workspace's path.",
            a.footer.path,
        ),
        (
            "footer-branch",
            "Git branch",
            "The branch of the workspace's repository, when it has one.",
            a.footer.branch,
        ),
        (
            "footer-memory",
            "Memory in use",
            "How much of this computer's memory is in use.",
            a.footer.memory,
        ),
        (
            "footer-proxy",
            "Proxy state",
            "Whether the recording proxy is listening, and where.",
            a.footer.proxy,
        ),
    ];
    let mut status = vec![page::switch(
        cx,
        "status-bar",
        "Status bar",
        "The bar along the window's bottom edge.",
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
        Group::new("Look", look),
        Group::new("Type and motion", type_and_motion),
        Group::new("Panes", panes).notes(["The gaps apply to the Surfaces look; Lines has none."]),
        Group::new("Status bar", status).notes(["The items show only while the status bar is on."]),
    ]
}

/// `a` with this section's settings back at their defaults; the other sections' kept.
pub(super) fn reset(a: Appearance) -> Appearance {
    Appearance {
        restore_tabs: a.restore_tabs,
        chat_width: a.chat_width,
        terminal_text: a.terminal_text,
        ..Appearance::default()
    }
}

/// What the section has: the look, then the layout, then the rendering, each under its heading.
pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let part =
        |part: &'static str, groups: Vec<Group<App>>| groups.into_iter().map(move |g| g.part(part));
    part("Theme and typography", look_groups(app, cx, size))
        .chain(part("Layout", layout::groups(app, cx, size)))
        .chain(part("Rendering", rendering::groups(app, cx, size)))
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
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-reset", "Reset appearance", Kind::Quiet)
                .disabled(a == reset(a))
                .on_press(|s: &mut App, act| change(s, act, |ap| *ap = reset(*ap)))
                .build(cx),
            layout::reset_button(app, cx),
            rendering::reset_button(app, cx),
            ui::button(cx, "settings-save", "Save", Kind::Primary)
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

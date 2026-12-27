//! The Layout section: new pane placement, split auto-balancing, pane padding,
//! unfocused dim strength, side tab bar ergonomics, customizable status bar segments,
//! named layout presets, and parked panes deck.

use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, row};

use crate::App;
use crate::host::now_ms;
use crate::shell::layout_state::{
    DIM_STRENGTH_RANGE, GROUP, LayoutPrefs, NewPanePlacement, PANE_PADDING_RANGE, PRESETS_GROUP,
    SIDE_TAB_WIDTH_RANGE, StatusBarStyle, StatusSegmentKind, default_status_segments,
};
use settings_ui::page::{self, Group, Named, Row, Stepper, nudge};
use ui::{self, Kind, Size, Tokens, space};

#[derive(Debug, Default)]
pub(super) struct LayoutSettingsState {
    pub prefs: LayoutPrefs,
    pub saved: Option<LayoutPrefs>,
    pub preset_name_draft: String,
}

impl LayoutSettingsState {
    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

/// Start the draft from what the settings file says, once.
pub(super) fn load(app: &mut App) {
    if app.scope.layout.saved.is_some() {
        return;
    }
    let prefs = app.shell.layout_prefs.clone();
    app.scope.layout.prefs = prefs.clone();
    app.scope.layout.saved = Some(prefs);
}

pub(super) fn save(app: &mut App) {
    let prefs = app.scope.layout.prefs.clone().normalized();
    if !app.save_setting(GROUP, &prefs) {
        return;
    }
    app.scope.layout.prefs = prefs.clone();
    app.shell.layout_prefs = prefs.clone();
    app.scope.layout.saved = Some(prefs);
    app.toast(
        Tone::Success,
        app.text("settings.layout.layout_settings_saved"),
    );
}

fn persist_presets(app: &mut App) {
    let presets = app.shell.layout_runtime.presets.clone();
    app.save_setting(PRESETS_GROUP, &presets);
}

fn save_current_preset(app: &mut App) {
    let name = app.scope.layout.preset_name_draft.trim().to_string();
    let snap = app.shell.capture_layout_snapshot(&name, now_ms());
    match app.shell.layout_runtime.save_preset(snap) {
        Ok(()) => {
            app.scope.layout.preset_name_draft.clear();
            persist_presets(app);
            app.toast(
                Tone::Success,
                app.format("settings.layout.saved_layout_preset", &[("name", &name)]),
            );
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let p = &app.scope.layout.prefs;
    let d = LayoutPrefs::default();
    let tk = Tokens::of(cx.theme());

    let pad_h = Stepper {
        base: "layout-pad-h",
        shown: cx.format(
            "settings.layout.px",
            &[("pane_padding_h", &p.pane_padding_h)],
        ),
        can_down: p.pane_padding_h > PANE_PADDING_RANGE.0,
        can_up: p.pane_padding_h < PANE_PADDING_RANGE.1,
        is_default: p.pane_padding_h == d.pane_padding_h,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.layout.prefs.pane_padding_h,
                false,
                2,
                PANE_PADDING_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.layout.prefs.pane_padding_h,
                true,
                2,
                PANE_PADDING_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.layout.prefs.pane_padding_h = LayoutPrefs::default().pane_padding_h
        },
    );

    let pad_v = Stepper {
        base: "layout-pad-v",
        shown: cx.format(
            "settings.layout.px_2",
            &[("pane_padding_v", &p.pane_padding_v)],
        ),
        can_down: p.pane_padding_v > PANE_PADDING_RANGE.0,
        can_up: p.pane_padding_v < PANE_PADDING_RANGE.1,
        is_default: p.pane_padding_v == d.pane_padding_v,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.layout.prefs.pane_padding_v,
                false,
                2,
                PANE_PADDING_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.layout.prefs.pane_padding_v,
                true,
                2,
                PANE_PADDING_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.layout.prefs.pane_padding_v = LayoutPrefs::default().pane_padding_v
        },
    );

    let dim_strength = Stepper {
        base: "layout-dim-strength",
        shown: format!("{}%", p.dim_unfocused_strength),
        can_down: p.dim_unfocused_strength > DIM_STRENGTH_RANGE.0,
        can_up: p.dim_unfocused_strength < DIM_STRENGTH_RANGE.1,
        is_default: p.dim_unfocused_strength == d.dim_unfocused_strength,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.layout.prefs.dim_unfocused_strength,
                false,
                5,
                DIM_STRENGTH_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.layout.prefs.dim_unfocused_strength,
                true,
                5,
                DIM_STRENGTH_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.layout.prefs.dim_unfocused_strength =
                LayoutPrefs::default().dim_unfocused_strength
        },
    );

    let side_w = Stepper {
        base: "layout-side-tab-w",
        shown: cx.format(
            "settings.layout.px_3",
            &[("side_tab_width", &p.side_tab_width)],
        ),
        can_down: p.side_tab_width > SIDE_TAB_WIDTH_RANGE.0,
        can_up: p.side_tab_width < SIDE_TAB_WIDTH_RANGE.1,
        is_default: p.side_tab_width == d.side_tab_width,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.layout.prefs.side_tab_width,
                false,
                10,
                SIDE_TAB_WIDTH_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.layout.prefs.side_tab_width,
                true,
                10,
                SIDE_TAB_WIDTH_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.layout.prefs.side_tab_width = LayoutPrefs::default().side_tab_width
        },
    );

    let panes_group = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "layout-placement",
                label: cx.text("settings.layout.new_pane_placement"),
                help: cx.text("settings.layout.where_pane_opened_beside_focused"),
            },
            &NewPanePlacement::ALL.map(|m| (m, super::word(cx, m.label()))),
            p.new_pane_placement,
            |s: &mut App, _, v| s.scope.layout.prefs.new_pane_placement = v,
        ),
        page::switch(
            cx,
            "layout-auto-balance",
            cx.text("settings.layout.balance_splits_automatically"),
            cx.text("settings.layout.re_equalize_sibling_split_ratios"),
            p.balance_splits_automatically,
            |s: &mut App, _, on| s.scope.layout.prefs.balance_splits_automatically = on,
        ),
        Row::inline(
            cx,
            "settings-row-layout-balance-now",
            cx.text("settings.layout.balance_active_splits"),
            cx.text("settings.layout.reset_every_split_divider_in"),
            ui::button(
                cx,
                "settings-layout-balance-now",
                cx.text("settings.layout.balance_now"),
                Kind::Quiet,
            )
            .on_press(|s: &mut App, _| {
                if s.shell.equalize_active_splits() {
                    s.toast(Tone::Success, s.text("settings.layout.splits_balanced"));
                } else {
                    s.toast(
                        Tone::Neutral,
                        s.text("settings.layout.active_tab_splits_are_already"),
                    );
                }
            })
            .build(cx),
        ),
        Row::auto(
            cx,
            size,
            "settings-row-layout-pad-h",
            cx.text("settings.layout.horizontal_pane_padding"),
            cx.text("settings.layout.inner_horizontal_margin_between_pane"),
            pad_h,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-layout-pad-v",
            cx.text("settings.layout.vertical_pane_padding"),
            cx.text("settings.layout.inner_vertical_margin_between_panes"),
            pad_v,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-layout-dim-strength",
            cx.text("settings.layout.unfocused_dim_strength"),
            cx.text("settings.layout.how_strongly_inactive_panes_fade"),
            dim_strength,
        ),
    ];

    let tabs_sidebar_group = vec![
        Row::auto(
            cx,
            size,
            "settings-row-layout-side-tab-w",
            cx.text("settings.layout.side_tab_bar_width"),
            cx.text("settings.layout.width_of_vertical_tab_strip"),
            side_w,
        ),
        page::switch(
            cx,
            "layout-hide-side-tabs",
            cx.text("settings.layout.auto_hide_side_tab_bar"),
            cx.text("settings.layout.collapse_side_tab_bar_until"),
            p.hide_side_tabs,
            |s: &mut App, _, on| s.scope.layout.prefs.hide_side_tabs = on,
        ),
        page::switch(
            cx,
            "layout-scroll-side-tabs",
            cx.text("settings.layout.scroll_side_tabs_to_switch"),
            cx.text("settings.layout.mouse_wheel_or_trackpad_scrolling"),
            p.scroll_over_side_tabs,
            |s: &mut App, _, on| s.scope.layout.prefs.scroll_over_side_tabs = on,
        ),
        page::switch(
            cx,
            "layout-number-tabs",
            cx.text("settings.layout.number_tabs_across_sessions"),
            cx.text("settings.layout.continue_sequential_tab_numbering_ac"),
            p.number_side_tabs_across_sessions,
            |s: &mut App, _, on| s.scope.layout.prefs.number_side_tabs_across_sessions = on,
        ),
        page::switch(
            cx,
            "layout-compact-folders",
            cx.text("settings.layout.compact_single_child_folders"),
            cx.text("settings.layout.join_lone_subfolder_with_its"),
            p.compact_folders,
            |s: &mut App, _, on| s.scope.layout.prefs.compact_folders = on,
        ),
        page::switch(
            cx,
            "layout-reveal-file",
            cx.text("settings.layout.reveal_active_file_in_sidebar"),
            cx.text("settings.layout.keep_files_sidebar_scrolled_to"),
            p.reveal_active_file,
            |s: &mut App, _, on| s.scope.layout.prefs.reveal_active_file = on,
        ),
    ];

    let mut status_rows = vec![page::choice(
        app,
        cx,
        size,
        Named {
            base: "layout-status-style",
            label: cx.text("settings.layout.status_bar_style"),
            help: cx.text("settings.layout.how_widgets_along_bottom_status"),
        },
        &StatusBarStyle::ALL.map(|st| (st, super::word(cx, st.label()))),
        p.status_bar_style,
        |s: &mut App, _, v| s.scope.layout.prefs.status_bar_style = v,
    )];
    let seg_len = p.status_segments.len();
    for (idx, seg) in p.status_segments.iter().enumerate() {
        let kind_id = seg.kind.id();
        let mut controls = row()
            .gap(space::XS)
            .align(Align::Center)
            .child(
                ui::icon_button(
                    cx,
                    &format!("settings-seg-up-{kind_id}"),
                    cx.text("settings.layout.move_up"),
                    Builtin::ChevronUp,
                )
                .disabled(idx == 0)
                .on_press(move |s: &mut App, _| {
                    s.scope.layout.prefs.move_segment(idx, -1);
                })
                .build(cx),
            )
            .child(
                ui::icon_button(
                    cx,
                    &format!("settings-seg-down-{kind_id}"),
                    cx.text("settings.layout.move_down"),
                    Builtin::ChevronDown,
                )
                .disabled(idx + 1 >= seg_len)
                .on_press(move |s: &mut App, _| {
                    s.scope.layout.prefs.move_segment(idx, 1);
                })
                .build(cx),
            );
        let proxy = seg.kind == StatusSegmentKind::ProxyState;
        if !proxy {
            controls = controls.child(
                ui::switch(
                    format!("settings-seg-on-{kind_id}"),
                    super::word(cx, seg.kind.label()),
                )
                .hide_label()
                .on(seg.enabled)
                .on_change(move |s: &mut App, _, on| {
                    if let Some(item) = s.scope.layout.prefs.status_segments.get_mut(idx) {
                        item.enabled = on;
                    }
                })
                .build(cx),
            );
        }
        status_rows.push(Row::inline(
            cx,
            &format!("settings-row-seg-{kind_id}"),
            if proxy {
                cx.text("settings.layout.proxy_state_order")
            } else {
                super::word(cx, seg.kind.label())
            },
            cx.format(
                "settings.layout.position_in_status_bar",
                &[("idx", &(idx + 1))],
            ),
            controls,
        ));
    }
    status_rows.push(Row::inline(
        cx,
        "settings-row-seg-reset",
        cx.text("settings.layout.reset_status_segments"),
        cx.text("settings.layout.restore_default_status_bar_segment"),
        ui::button(
            cx,
            "settings-seg-reset",
            cx.text("settings.layout.reset_order"),
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| {
            s.scope.layout.prefs.status_segments = default_status_segments();
        })
        .build(cx),
    ));

    let mut preset_rows = vec![Row::stacked(
        cx,
        "settings-row-layout-preset-new",
        cx.text("settings.layout.save_layout_preset"),
        cx.text("settings.layout.capture_current_open_tabs_splits"),
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(
                    cx,
                    "settings-layout-preset-name",
                    cx.text("settings.layout.preset_name"),
                    app.scope.layout.preset_name_draft.clone(),
                )
                .placeholder(cx.text("settings.layout.web_audit_split"))
                .on_change(|s: &mut App, _, v| s.scope.layout.preset_name_draft = v)
                .on_submit(|s: &mut App, _| save_current_preset(s))
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .child(
                ui::button(
                    cx,
                    "settings-layout-preset-save",
                    cx.text("settings.layout.save_preset"),
                    Kind::Primary,
                )
                .disabled(app.scope.layout.preset_name_draft.trim().is_empty())
                .on_press(|s: &mut App, _| save_current_preset(s))
                .build(cx),
            ),
    )];

    for (idx, preset) in app.shell.layout_runtime.presets.iter().enumerate() {
        let name_restore = preset.name.clone();
        let name_delete = preset.name.clone();
        let tab_count = preset.tab_panes.len();
        preset_rows.push(Row::auto(
            cx,
            size,
            &format!("settings-row-layout-preset-{idx}"),
            &preset.name,
            cx.format(
                "settings.layout.preset_counts",
                &[
                    (
                        "tabs",
                        &cx.plural(
                            "shell.palette.tab_count",
                            tab_count as f64,
                            &[("count", &tab_count)],
                        ),
                    ),
                    (
                        "parked",
                        &cx.plural(
                            "settings.layout.parked_count",
                            preset.parked_panes.len() as f64,
                            &[("count", &(preset.parked_panes.len()))],
                        ),
                    ),
                ],
            ),
            row()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::button(
                        cx,
                        &format!("settings-layout-preset-restore-{idx}"),
                        cx.text("settings.layout.restore"),
                        Kind::Quiet,
                    )
                    .on_press(move |s: &mut App, act: &mut Act| {
                        let snap = s
                            .shell
                            .layout_runtime
                            .presets
                            .iter()
                            .find(|p| p.name == name_restore)
                            .cloned();
                        if let Some(snap) = snap {
                            s.shell.restore_layout_snapshot(&snap);
                            s.opened_active(act);
                            s.toast(
                                Tone::Success,
                                s.format(
                                    "settings.layout.restored_layout",
                                    &[("name", &snap.name)],
                                ),
                            );
                        }
                    })
                    .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("settings-layout-preset-del-{idx}"),
                        cx.text("settings.layout.delete_preset"),
                        Builtin::Close,
                    )
                    .on_press(move |s: &mut App, _| {
                        if s.shell.layout_runtime.delete_preset(&name_delete) {
                            persist_presets(s);
                        }
                    })
                    .build(cx),
                ),
        ));
    }

    if app.shell.layout_runtime.undo_snapshot.is_some() {
        preset_rows.push(Row::inline(
            cx,
            "settings-row-layout-undo",
            cx.text("settings.layout.undo_last_rearrangement"),
            cx.text("settings.layout.restore_layout_snapshot_captured_bef"),
            ui::button(
                cx,
                "settings-layout-undo",
                cx.text("settings.layout.undo"),
                Kind::Quiet,
            )
            .on_press(|s: &mut App, act: &mut Act| {
                if let Some(snap) = s.shell.layout_runtime.undo_snapshot.take() {
                    s.shell.restore_layout_snapshot(&snap);
                    s.opened_active(act);
                    s.toast(
                        Tone::Success,
                        s.text("settings.layout.previous_layout_restored"),
                    );
                }
            })
            .build(cx),
        ));
    }

    for (idx, pane) in app.shell.layout_runtime.parked.iter().copied().enumerate() {
        preset_rows.push(Row::inline(
            cx,
            &format!("settings-row-parked-{idx}"),
            cx.text(pane.title_key()),
            cx.text("settings.layout.parked_pane_state_kept_running"),
            ui::button(
                cx,
                &format!("settings-unpark-{idx}"),
                cx.text("settings.layout.unpark"),
                Kind::Quiet,
            )
            .on_press(move |s: &mut App, act: &mut Act| {
                if s.shell.unpark_pane(pane) {
                    s.opened_active(act);
                }
            })
            .build(cx),
        ));
    }

    vec![
        Group::new(cx.text("settings.layout.panes_and_splits"), panes_group),
        Group::new(
            cx.text("settings.layout.tabs_and_sidebar"),
            tabs_sidebar_group,
        ),
        Group::new(cx.text("settings.layout.status_bar_segments"), status_rows),
        Group::new(
            cx.text("settings.layout.presets_and_parked_panes"),
            preset_rows,
        ),
    ]
}

/// Whether the draft differs from what is saved.
pub(super) fn dirty(app: &App) -> bool {
    app.scope.layout.dirty()
}

/// Puts the draft back at the defaults; Save keeps them.
pub(super) fn reset_button(app: &App, cx: &Cx) -> Option<El<App>> {
    (app.scope.layout.prefs != LayoutPrefs::default()).then(|| {
        ui::button(
            cx,
            "settings-layout-reset",
            cx.text("settings.layout.reset_layout"),
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| s.scope.layout.prefs = LayoutPrefs::default())
        .build(cx)
    })
}

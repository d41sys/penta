//! The Layout section: new pane placement, split auto-balancing, pane padding,
//! unfocused dim strength, side tab bar ergonomics, customizable status bar segments,
//! named layout presets, and parked panes deck.

use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, row};

use super::page::{self, Group, Named, Row, Stepper, footer, nudge, status_text};
use super::prefs::{load_kv_json, save_kv_json};
use crate::App;
use crate::host::now_ms;
use crate::shell::layout_state::{
    DIM_STRENGTH_RANGE, LAYOUT_PREFS_KV, LAYOUT_PRESETS_KV, LayoutPrefs, LayoutSnapshot,
    NewPanePlacement, PANE_PADDING_RANGE, SIDE_TAB_WIDTH_RANGE, StatusBarStyle,
    default_status_segments,
};
use crate::ui::{self, Kind, Size, Tokens, space};

#[derive(Debug, Default)]
pub(super) struct LayoutSettingsState {
    pub loaded: bool,
    pub prefs: LayoutPrefs,
    pub saved: Option<LayoutPrefs>,
    pub saving: bool,
    pub preset_name_draft: String,
}

impl LayoutSettingsState {
    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

pub(super) fn load(app: &mut App) {
    if app.scope.layout.loaded {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.scope.layout.loaded = true;
        app.scope.layout.saved = Some(app.scope.layout.prefs.clone());
        return;
    };
    app.scope.layout.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let prefs = load_kv_json::<LayoutPrefs>(&host.store, LAYOUT_PREFS_KV)?.normalized();
                let presets = load_kv_json::<Vec<LayoutSnapshot>>(&host.store, LAYOUT_PRESETS_KV)?;
                Ok::<_, String>((prefs, presets))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((prefs, presets)) => {
                app.shell.layout_prefs = prefs.clone();
                app.shell.layout_runtime.presets = presets;
                app.scope.layout.prefs = prefs.clone();
                app.scope.layout.saved = Some(prefs);
            }
            Err(e) => app.toast(Tone::Danger, format!("Layout settings: {e}")),
        },
    );
}

fn save(app: &mut App) {
    if app.scope.layout.saving {
        return;
    }
    let prefs = app.scope.layout.prefs.clone().normalized();
    app.scope.layout.prefs = prefs.clone();
    app.shell.layout_prefs = prefs.clone();
    let presets = app.shell.layout_runtime.presets.clone();
    let Some(host) = app.host.clone() else {
        app.scope.layout.saved = Some(prefs);
        return;
    };
    app.scope.layout.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_kv_json(&host.store, LAYOUT_PREFS_KV, &prefs)?;
                save_kv_json(&host.store, LAYOUT_PRESETS_KV, &presets)?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.layout.saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.layout.saved = Some(prefs);
                    app.toast(Tone::Success, "Layout settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Layout settings not saved: {e}")),
            }
        },
    );
}

fn persist_presets(app: &mut App) {
    let presets = app.shell.layout_runtime.presets.clone();
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_kv_json(&host.store, LAYOUT_PRESETS_KV, &presets)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if let Err(e) = res {
                app.toast(Tone::Danger, format!("Layout presets not saved: {e}"));
            }
        },
    );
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
                format!("Saved layout preset \u{201c}{name}\u{201d}."),
            );
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group> {
    let p = &app.scope.layout.prefs;
    let d = LayoutPrefs::default();
    let tk = Tokens::of(cx.theme());

    let pad_h = Stepper {
        base: "layout-pad-h",
        shown: format!("{} px", p.pane_padding_h),
        can_down: p.pane_padding_h > PANE_PADDING_RANGE.0,
        can_up: p.pane_padding_h < PANE_PADDING_RANGE.1,
        is_default: p.pane_padding_h == d.pane_padding_h,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.layout.prefs.pane_padding_h,
                false,
                2,
                PANE_PADDING_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.layout.prefs.pane_padding_h,
                true,
                2,
                PANE_PADDING_RANGE,
            )
        },
        |s, _| s.scope.layout.prefs.pane_padding_h = LayoutPrefs::default().pane_padding_h,
    );

    let pad_v = Stepper {
        base: "layout-pad-v",
        shown: format!("{} px", p.pane_padding_v),
        can_down: p.pane_padding_v > PANE_PADDING_RANGE.0,
        can_up: p.pane_padding_v < PANE_PADDING_RANGE.1,
        is_default: p.pane_padding_v == d.pane_padding_v,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.layout.prefs.pane_padding_v,
                false,
                2,
                PANE_PADDING_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.layout.prefs.pane_padding_v,
                true,
                2,
                PANE_PADDING_RANGE,
            )
        },
        |s, _| s.scope.layout.prefs.pane_padding_v = LayoutPrefs::default().pane_padding_v,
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
        |s, _| {
            nudge(
                &mut s.scope.layout.prefs.dim_unfocused_strength,
                false,
                5,
                DIM_STRENGTH_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.layout.prefs.dim_unfocused_strength,
                true,
                5,
                DIM_STRENGTH_RANGE,
            )
        },
        |s, _| {
            s.scope.layout.prefs.dim_unfocused_strength =
                LayoutPrefs::default().dim_unfocused_strength
        },
    );

    let side_w = Stepper {
        base: "layout-side-tab-w",
        shown: format!("{} px", p.side_tab_width),
        can_down: p.side_tab_width > SIDE_TAB_WIDTH_RANGE.0,
        can_up: p.side_tab_width < SIDE_TAB_WIDTH_RANGE.1,
        is_default: p.side_tab_width == d.side_tab_width,
    }
    .build(
        cx,
        |s, _| {
            nudge(
                &mut s.scope.layout.prefs.side_tab_width,
                false,
                10,
                SIDE_TAB_WIDTH_RANGE,
            )
        },
        |s, _| {
            nudge(
                &mut s.scope.layout.prefs.side_tab_width,
                true,
                10,
                SIDE_TAB_WIDTH_RANGE,
            )
        },
        |s, _| s.scope.layout.prefs.side_tab_width = LayoutPrefs::default().side_tab_width,
    );

    let panes_group = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "layout-placement",
                label: "New pane placement",
                help: "Where a pane opened beside the focused one lands.",
            },
            &NewPanePlacement::ALL.map(|m| (m, m.label())),
            p.new_pane_placement,
            |s, _, v| s.scope.layout.prefs.new_pane_placement = v,
        ),
        page::switch(
            cx,
            "layout-auto-balance",
            "Balance splits automatically",
            "Re-equalize sibling split ratios whenever a pane is added or closed.",
            p.balance_splits_automatically,
            |s, _, on| s.scope.layout.prefs.balance_splits_automatically = on,
        ),
        Row::inline(
            cx,
            "settings-row-layout-balance-now",
            "Balance active splits",
            "Reset every split divider in the active tab to equal proportions.",
            ui::button(
                cx,
                "settings-layout-balance-now",
                "Balance now",
                Kind::Quiet,
            )
            .on_press(|s: &mut App, _| {
                if s.shell.equalize_active_splits() {
                    s.toast(Tone::Success, "Splits balanced.");
                } else {
                    s.toast(Tone::Neutral, "Active tab splits are already balanced.");
                }
            })
            .build(cx),
        ),
        Row::auto(
            cx,
            size,
            "settings-row-layout-pad-h",
            "Horizontal pane padding",
            "Inner horizontal margin between a pane's border and its content.",
            pad_h,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-layout-pad-v",
            "Vertical pane padding",
            "Inner vertical margin between a pane's border and its content.",
            pad_v,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-layout-dim-strength",
            "Unfocused dim strength",
            "How strongly inactive panes fade when Dim unfocused panes is enabled.",
            dim_strength,
        ),
    ];

    let tabs_sidebar_group = vec![
        Row::auto(
            cx,
            size,
            "settings-row-layout-side-tab-w",
            "Side tab bar width",
            "Width of the vertical tab strip when Tabs are placed on the Side.",
            side_w,
        ),
        page::switch(
            cx,
            "layout-hide-side-tabs",
            "Auto-hide side tab bar",
            "Collapse the side tab bar until hovered or toggled via shortcut.",
            p.hide_side_tabs,
            |s, _, on| s.scope.layout.prefs.hide_side_tabs = on,
        ),
        page::switch(
            cx,
            "layout-scroll-side-tabs",
            "Scroll side tabs to switch",
            "Mouse wheel or trackpad scrolling over the side tab bar cycles active tabs.",
            p.scroll_over_side_tabs,
            |s, _, on| s.scope.layout.prefs.scroll_over_side_tabs = on,
        ),
        page::switch(
            cx,
            "layout-number-tabs",
            "Number tabs across sessions",
            "Continue sequential tab numbering across all workspace sessions.",
            p.number_side_tabs_across_sessions,
            |s, _, on| s.scope.layout.prefs.number_side_tabs_across_sessions = on,
        ),
        page::switch(
            cx,
            "layout-compact-folders",
            "Compact single-child folders",
            "Join a lone subfolder with its parent path in the Files sidebar.",
            p.compact_folders,
            |s, _, on| s.scope.layout.prefs.compact_folders = on,
        ),
        page::switch(
            cx,
            "layout-reveal-file",
            "Reveal active file in sidebar",
            "Keep the Files sidebar scrolled to whichever file is focused.",
            p.reveal_active_file,
            |s, _, on| s.scope.layout.prefs.reveal_active_file = on,
        ),
    ];

    let mut status_rows = vec![page::choice(
        app,
        cx,
        size,
        Named {
            base: "layout-status-style",
            label: "Status bar style",
            help: "How widgets along the bottom status bar are separated.",
        },
        &StatusBarStyle::ALL.map(|st| (st, st.label())),
        p.status_bar_style,
        |s, _, v| s.scope.layout.prefs.status_bar_style = v,
    )];
    let seg_len = p.status_segments.len();
    for (idx, seg) in p.status_segments.iter().enumerate() {
        let kind_id = seg.kind.id();
        let controls = row()
            .gap(space::XS)
            .align(Align::Center)
            .child(
                ui::icon_button(
                    cx,
                    &format!("settings-seg-up-{kind_id}"),
                    "Move up",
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
                    "Move down",
                    Builtin::ChevronDown,
                )
                .disabled(idx + 1 >= seg_len)
                .on_press(move |s: &mut App, _| {
                    s.scope.layout.prefs.move_segment(idx, 1);
                })
                .build(cx),
            )
            .child(
                ui::switch(format!("settings-seg-on-{kind_id}"), seg.kind.label())
                    .hide_label()
                    .on(seg.enabled)
                    .on_change(move |s: &mut App, _, on| {
                        if let Some(item) = s.scope.layout.prefs.status_segments.get_mut(idx) {
                            item.enabled = on;
                        }
                    })
                    .build(cx),
            );
        status_rows.push(Row::inline(
            cx,
            &format!("settings-row-seg-{kind_id}"),
            seg.kind.label(),
            format!("Position {} in status bar.", idx + 1),
            controls,
        ));
    }
    status_rows.push(Row::inline(
        cx,
        "settings-row-seg-reset",
        "Reset status segments",
        "Restore default status bar segment order and visibility.",
        ui::button(cx, "settings-seg-reset", "Reset order", Kind::Quiet)
            .on_press(|s: &mut App, _| {
                s.scope.layout.prefs.status_segments = default_status_segments();
            })
            .build(cx),
    ));

    let mut preset_rows = vec![Row::stacked(
        cx,
        "settings-row-layout-preset-new",
        "Save layout preset",
        "Capture the current open tabs, splits, and parked panes as a reusable preset.",
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(
                    cx,
                    "settings-layout-preset-name",
                    "Preset name",
                    app.scope.layout.preset_name_draft.clone(),
                )
                .placeholder("Web Audit Split")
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
                    "Save preset",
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
            format!(
                "{tab_count} tab(s), {} parked pane(s).",
                preset.parked_panes.len()
            ),
            row()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::button(
                        cx,
                        &format!("settings-layout-preset-restore-{idx}"),
                        "Restore",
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
                                format!("Restored layout \u{201c}{}\u{201d}.", snap.name),
                            );
                        }
                    })
                    .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("settings-layout-preset-del-{idx}"),
                        "Delete preset",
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
            "Undo last rearrangement",
            "Restore the layout snapshot captured before the previous automatic rearrangement.",
            ui::button(cx, "settings-layout-undo", "Undo", Kind::Quiet)
                .on_press(|s: &mut App, act: &mut Act| {
                    if let Some(snap) = s.shell.layout_runtime.undo_snapshot.take() {
                        s.shell.restore_layout_snapshot(&snap);
                        s.opened_active(act);
                        s.toast(Tone::Success, "Previous layout restored.");
                    }
                })
                .build(cx),
        ));
    }

    for (idx, pane) in app.shell.layout_runtime.parked.iter().copied().enumerate() {
        preset_rows.push(Row::inline(
            cx,
            &format!("settings-row-parked-{idx}"),
            pane.title(),
            "Parked pane (state kept running off-screen).",
            ui::button(cx, &format!("settings-unpark-{idx}"), "Unpark", Kind::Quiet)
                .on_press(move |s: &mut App, act: &mut Act| {
                    if s.shell.unpark_pane(pane) {
                        s.opened_active(act);
                    }
                })
                .build(cx),
        ));
    }

    vec![
        Group::new("Panes and splits", panes_group),
        Group::new("Tabs and sidebar", tabs_sidebar_group),
        Group::new("Status bar segments", status_rows),
        Group::new("Presets and parked panes", preset_rows),
    ]
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let st = &app.scope.layout;
    let dirty = st.dirty();
    let has_custom = st.prefs != LayoutPrefs::default();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-layout-status",
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-layout-reset", "Reset layout", Kind::Quiet)
                .icon(Builtin::Refresh)
                .disabled(!has_custom)
                .on_press(|s: &mut App, _| s.scope.layout.prefs = LayoutPrefs::default())
                .build(cx),
            ui::button(cx, "settings-layout-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .loading(st.saving)
                .on_press(|s: &mut App, _| save(s))
                .build(cx),
        ],
    ))
}

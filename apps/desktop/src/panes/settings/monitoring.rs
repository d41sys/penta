//! The Monitoring section: 240-frame phase breakdown telemetry, live subsystem counters,
//! frame stats HUD toggle, and Chrome Trace JSON recording/export.

use domain::{
    FrameBudgetPreset, FramePhaseSample, FrameWakeReason, MonitorPrefs, SAMPLE_INTERVAL_RANGE_MS,
};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, row};

use crate::App;
use crate::host::now_ms;
use settings_ui::page::{self, Group, Named, Row, Stepper, footer, nudge, status_text};
use ui::{self, Kind, Size, space};

#[derive(Debug, Default)]
pub(super) struct MonitoringSettingsState {
    pub loaded: bool,
    pub prefs: MonitorPrefs,
    pub saved: Option<MonitorPrefs>,
    pub saving: bool,
    pub last_trace_path: Option<String>,
}

impl MonitoringSettingsState {
    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

pub(super) fn load(app: &mut App) {
    if app.scope.monitoring.loaded {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.scope.monitoring.loaded = true;
        app.scope.monitoring.saved = Some(app.scope.monitoring.prefs.clone());
        return;
    };
    app.scope.monitoring.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                MonitorPrefs::load(&host.store).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(prefs) => {
                app.shell.rendering_prefs.show_frame_stats_hud = prefs.show_hud_overlay;
                app.scope.monitoring.prefs = prefs.clone();
                app.scope.monitoring.saved = Some(prefs);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.monitoring.monitoring_settings", &[("e", &e)]),
            ),
        },
    );
}

fn save(app: &mut App) {
    if app.scope.monitoring.saving {
        return;
    }
    let prefs = app.scope.monitoring.prefs.clone().normalized();
    app.scope.monitoring.prefs = prefs.clone();
    app.shell.rendering_prefs.show_frame_stats_hud = prefs.show_hud_overlay;
    let Some(host) = app.host.clone() else {
        app.scope.monitoring.saved = Some(prefs);
        return;
    };
    app.scope.monitoring.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                prefs
                    .save(&host.store, now_ms())
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.monitoring.saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.monitoring.saved = Some(prefs);
                    app.toast(
                        Tone::Success,
                        app.text("settings.monitoring.monitoring_settings_saved"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format(
                        "settings.monitoring.monitoring_settings_not_saved",
                        &[("e", &e)],
                    ),
                ),
            }
        },
    );
}

fn export_trace(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(
            Tone::Warning,
            app.text("settings.monitoring.open_workspace_to_export_performance"),
        );
        return;
    };
    let json = match app.shell.perf_monitor.trace.export_chrome_trace_json() {
        Ok(j) => j,
        Err(e) => {
            app.toast(
                Tone::Danger,
                app.format(
                    "settings.monitoring.trace_serialization_failed",
                    &[("e", &e)],
                ),
            );
            return;
        }
    };
    let ts = now_ms();
    let rel = format!("diagnostics/penta-trace-{ts}.json");
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let root = policy::WorkspaceRoot::open(&host.folder).map_err(|e| e.to_string())?;
                root.write_bytes(&rel, json.as_bytes())
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(rel)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(rel) => {
                app.scope.monitoring.last_trace_path = Some(rel.clone());
                app.toast(
                    Tone::Success,
                    app.format(
                        "settings.monitoring.saved_chrome_trace_json_to",
                        &[("rel", &rel)],
                    ),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.monitoring.trace_export_failed", &[("e", &e)]),
            ),
        },
    );
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let st = &app.scope.monitoring;
    let p = &st.prefs;
    let d = MonitorPrefs::default();
    let summary = app.shell.perf_monitor.summary();
    let metrics = app.shell.perf_monitor.metrics;
    let recording = app.shell.perf_monitor.trace.is_recording();
    let event_count = app.shell.perf_monitor.trace.event_count();

    let interval = Stepper {
        base: "mon-interval",
        shown: cx.format(
            "settings.monitoring.ms",
            &[("sample_interval_ms", &p.sample_interval_ms)],
        ),
        can_down: p.sample_interval_ms > SAMPLE_INTERVAL_RANGE_MS.0,
        can_up: p.sample_interval_ms < SAMPLE_INTERVAL_RANGE_MS.1,
        is_default: p.sample_interval_ms == d.sample_interval_ms,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.monitoring.prefs.sample_interval_ms,
                false,
                250,
                SAMPLE_INTERVAL_RANGE_MS,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.monitoring.prefs.sample_interval_ms,
                true,
                250,
                SAMPLE_INTERVAL_RANGE_MS,
            )
        },
        |s: &mut App, _| {
            s.scope.monitoring.prefs.sample_interval_ms = MonitorPrefs::default().sample_interval_ms
        },
    );

    let rss_mib = metrics.rss_bytes as f64 / (1024.0 * 1024.0);
    let telemetry_rows = vec![
        Row::inline(
            cx,
            "settings-row-mon-fps",
            cx.text("settings.monitoring.rolling_frame_rate_240_frames"),
            cx.format(
                "settings.monitoring.avg_ms_p95_ms_worst_2",
                &[
                    ("avg_frame_ms", &(format!("{:.2}", summary.avg_frame_ms))),
                    ("p95_frame_ms", &(format!("{:.2}", summary.p95_frame_ms))),
                    (
                        "worst_frame_ms",
                        &(format!("{:.2}", summary.worst_frame_ms)),
                    ),
                    ("over_budget_16ms", &summary.over_budget_16ms),
                ],
            ),
            ui::tag(
                cx,
                cx.format(
                    "settings.monitoring.fps",
                    &[("current_fps", &(format!("{:.0}", summary.current_fps)))],
                ),
                if summary.over_budget_33ms > 0 {
                    Tone::Warning
                } else {
                    Tone::Success
                },
            ),
        ),
        Row::inline(
            cx,
            "settings-row-mon-phases",
            cx.text("settings.monitoring.average_phase_breakdown"),
            cx.format(
                "settings.monitoring.input_ms_style_ms_layout_2",
                &[
                    ("avg_input_ms", &(format!("{:.2}", summary.avg_input_ms))),
                    ("avg_style_ms", &(format!("{:.2}", summary.avg_style_ms))),
                    ("avg_layout_ms", &(format!("{:.2}", summary.avg_layout_ms))),
                    ("avg_paint_ms", &(format!("{:.2}", summary.avg_paint_ms))),
                    ("avg_gpu_ms", &(format!("{:.2}", summary.avg_gpu_ms))),
                ],
            ),
            ui::tag(
                cx,
                cx.format(
                    "settings.monitoring.frames",
                    &[("frame_count", &summary.frame_count)],
                ),
                Tone::Neutral,
            ),
        ),
        Row::auto(
            cx,
            size,
            "settings-row-mon-subsystems",
            cx.text("settings.monitoring.process_and_subsystem_counters"),
            cx.format(
                "settings.monitoring.cpu_rss_mib_active_pty_2",
                &[
                    ("cpu_pct", &(format!("{:.1}", metrics.cpu_pct))),
                    ("rss_mib", &(format!("{:.1}", rss_mib))),
                    ("active_ptys", &metrics.active_ptys),
                    ("active_proxy_conns", &metrics.active_proxy_conns),
                    ("active_agent_runs", &metrics.active_agent_runs),
                ],
            ),
            ui::button(
                cx,
                "settings-mon-sample",
                cx.text("settings.monitoring.sample_frame"),
                Kind::Quiet,
            )
            .on_press(|s: &mut App, _| {
                let next_num = s.shell.perf_monitor.frames().len() as u64 + 1;
                s.shell.perf_monitor.push_frame(FramePhaseSample {
                    frame_number: next_num,
                    timestamp_ms: now_ms(),
                    total_ms: 4.2,
                    input_ms: 0.4,
                    style_ms: 0.8,
                    layout_ms: 1.0,
                    paint_ms: 1.1,
                    gpu_ms: 0.9,
                    other_ms: 0.0,
                    wake_reason: FrameWakeReason::Tick,
                    restyled_nodes: 2,
                    laid_out_nodes: 1,
                });
            })
            .build(cx),
        ),
    ];

    let trace_controls = if size == Size::Compact {
        page::controls(cx)
    } else {
        row().gap(space::SM).align(Align::Center)
    }
    .child(ui::tag(
        cx,
        if recording {
            cx.format(
                "settings.monitoring.recording",
                &[("event_count", &event_count)],
            )
        } else {
            cx.format(
                "settings.monitoring.events",
                &[("event_count", &event_count)],
            )
        },
        if recording {
            Tone::Accent
        } else {
            Tone::Neutral
        },
    ))
    .child(
        ui::button(
            cx,
            "settings-mon-trace-toggle",
            if recording {
                cx.text("settings.monitoring.stop_trace")
            } else {
                cx.text("settings.monitoring.start_trace")
            },
            if recording {
                Kind::Quiet
            } else {
                Kind::Primary
            },
        )
        .on_press(|s: &mut App, _| {
            if s.shell.perf_monitor.trace.is_recording() {
                s.shell.perf_monitor.trace.stop();
            } else {
                s.shell.perf_monitor.trace.start();
            }
        })
        .build(cx),
    )
    .child(
        ui::button(
            cx,
            "settings-mon-trace-export",
            cx.text("settings.monitoring.export_json"),
            Kind::Quiet,
        )
        .icon(Builtin::Download)
        .disabled(event_count == 0)
        .on_press(|s: &mut App, _| export_trace(s))
        .build(cx),
    )
    .child(
        ui::button(
            cx,
            "settings-mon-clear",
            cx.text("settings.monitoring.clear"),
            Kind::Quiet,
        )
        .disabled(summary.frame_count == 0)
        .on_press(|s: &mut App, _| s.shell.perf_monitor.clear())
        .build(cx),
    );

    let mut trace_rows = vec![Row::auto(
        cx,
        size,
        "settings-row-mon-trace",
        cx.text("settings.monitoring.chrome_trace_recorder"),
        cx.text("settings.monitoring.capture_per_phase_frame_events"),
        trace_controls,
    )];
    for (idx, slow) in app.shell.perf_monitor.slowest_frames(4).iter().enumerate() {
        trace_rows.push(Row::inline(
            cx,
            &format!("settings-row-mon-slow-{idx}"),
            &cx.format(
                "settings.monitoring.frame",
                &[("frame_number", &slow.frame_number)],
            ),
            cx.format(
                "settings.monitoring.wake_layout_ms_paint_ms_2",
                &[
                    ("label", &(slow.wake_reason.label())),
                    ("layout_ms", &(format!("{:.2}", slow.layout_ms))),
                    ("paint_ms", &(format!("{:.2}", slow.paint_ms))),
                    ("gpu_ms", &(format!("{:.2}", slow.gpu_ms))),
                ],
            ),
            ui::tag(
                cx,
                cx.format(
                    "settings.monitoring.ms_2",
                    &[("total_ms", &(format!("{:.1}", slow.total_ms)))],
                ),
                if slow.total_ms > p.frame_budget.ms() {
                    Tone::Warning
                } else {
                    Tone::Neutral
                },
            ),
        ));
    }

    let config_rows = vec![
        page::switch(
            cx,
            "mon-enabled",
            cx.text("settings.monitoring.collect_live_frame_telemetry"),
            cx.text("settings.monitoring.track_rolling_240_frame_phase"),
            p.enabled,
            |s: &mut App, _, on| s.scope.monitoring.prefs.enabled = on,
        ),
        page::switch(
            cx,
            "mon-hud",
            cx.text("settings.monitoring.show_top_right_frame_stats"),
            cx.text("settings.monitoring.overlay_live_fps_and_ms"),
            p.show_hud_overlay,
            |s: &mut App, _, on| s.scope.monitoring.prefs.show_hud_overlay = on,
        ),
        page::switch(
            cx,
            "mon-bg-profile",
            cx.text("settings.monitoring.background_profiling"),
            cx.text("settings.monitoring.continue_sampling_subsystem_counters"),
            p.background_profiling,
            |s: &mut App, _, on| s.scope.monitoring.prefs.background_profiling = on,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "mon-budget",
                label: cx.text("settings.monitoring.frame_budget_threshold"),
                help: cx.text("settings.monitoring.frames_exceeding_this_duration_are"),
            },
            &FrameBudgetPreset::ALL.map(|b| (b, b.label())),
            p.frame_budget,
            |s: &mut App, _, v| s.scope.monitoring.prefs.frame_budget = v,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-mon-interval",
            cx.text("settings.monitoring.subsystem_sample_interval"),
            cx.text("settings.monitoring.how_frequently_cpu_rss_pty"),
            interval,
        ),
    ];

    vec![
        Group::new(
            cx.text("settings.monitoring.live_telemetry"),
            telemetry_rows,
        ),
        Group::new(
            cx.text("settings.monitoring.trace_recording_and_slowest_frames"),
            trace_rows,
        ),
        Group::new(
            cx.text("settings.monitoring.monitoring_preferences"),
            config_rows,
        ),
    ]
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let st = &app.scope.monitoring;
    let dirty = st.dirty();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-monitoring-status",
            if dirty {
                cx.text("settings.monitoring.unsaved_changes")
            } else {
                cx.text("settings.monitoring.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-monitoring-save",
                cx.text("settings.monitoring.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .loading(st.saving)
            .on_press(|s: &mut App, _| save(s))
            .build(cx),
        ],
    ))
}

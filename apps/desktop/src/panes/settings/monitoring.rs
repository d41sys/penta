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
            Err(e) => app.toast(Tone::Danger, format!("Monitoring settings: {e}")),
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
                    app.toast(Tone::Success, "Monitoring settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Monitoring settings not saved: {e}")),
            }
        },
    );
}

fn export_trace(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(
            Tone::Warning,
            "Open a workspace to export a performance trace.",
        );
        return;
    };
    let json = match app.shell.perf_monitor.trace.export_chrome_trace_json() {
        Ok(j) => j,
        Err(e) => {
            app.toast(Tone::Danger, format!("Trace serialization failed: {e}"));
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
                app.toast(Tone::Success, format!("Saved Chrome Trace JSON to {rel}."));
            }
            Err(e) => app.toast(Tone::Danger, format!("Trace export failed: {e}")),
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
        shown: format!("{} ms", p.sample_interval_ms),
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
            "Rolling frame rate (240 frames)",
            format!(
                "Avg {:.2} ms, p95 {:.2} ms, worst {:.2} ms ({} over 16 ms budget).",
                summary.avg_frame_ms,
                summary.p95_frame_ms,
                summary.worst_frame_ms,
                summary.over_budget_16ms
            ),
            ui::tag(
                cx,
                format!("{:.0} fps", summary.current_fps),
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
            "Average phase breakdown",
            format!(
                "Input {:.2} ms, Style {:.2} ms, Layout {:.2} ms, Paint {:.2} ms, GPU {:.2} ms.",
                summary.avg_input_ms,
                summary.avg_style_ms,
                summary.avg_layout_ms,
                summary.avg_paint_ms,
                summary.avg_gpu_ms
            ),
            ui::tag(cx, format!("{} frames", summary.frame_count), Tone::Neutral),
        ),
        Row::inline(
            cx,
            "settings-row-mon-subsystems",
            "Process and subsystem counters",
            format!(
                "CPU {:.1}%, RSS {:.1} MiB, {} active PTY(s), {} proxy conn(s), {} agent run(s).",
                metrics.cpu_pct,
                rss_mib,
                metrics.active_ptys,
                metrics.active_proxy_conns,
                metrics.active_agent_runs
            ),
            ui::button(cx, "settings-mon-sample", "Sample frame", Kind::Quiet)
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

    let trace_controls = row()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::tag(
            cx,
            if recording {
                format!("Recording ({event_count})")
            } else {
                format!("{event_count} events")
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
                    "Stop trace"
                } else {
                    "Start trace"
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
            ui::button(cx, "settings-mon-trace-export", "Export JSON", Kind::Quiet)
                .icon(Builtin::Download)
                .disabled(event_count == 0)
                .on_press(|s: &mut App, _| export_trace(s))
                .build(cx),
        )
        .child(
            ui::button(cx, "settings-mon-clear", "Clear", Kind::Quiet)
                .disabled(summary.frame_count == 0)
                .on_press(|s: &mut App, _| s.shell.perf_monitor.clear())
                .build(cx),
        );

    let mut trace_rows = vec![Row::auto(
        cx,
        size,
        "settings-row-mon-trace",
        "Chrome Trace recorder",
        "Capture per-phase frame events (capped at 50,000 events) and export standard Trace Event JSON.",
        trace_controls,
    )];
    for (idx, slow) in app.shell.perf_monitor.slowest_frames(4).iter().enumerate() {
        trace_rows.push(Row::inline(
            cx,
            &format!("settings-row-mon-slow-{idx}"),
            &format!("Frame #{}", slow.frame_number),
            format!(
                "Wake: {} (layout {:.2} ms, paint {:.2} ms, gpu {:.2} ms).",
                slow.wake_reason.label(),
                slow.layout_ms,
                slow.paint_ms,
                slow.gpu_ms
            ),
            ui::tag(
                cx,
                format!("{:.1} ms", slow.total_ms),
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
            "Collect live frame telemetry",
            "Track rolling 240-frame phase timings and wake reasons with bounded memory.",
            p.enabled,
            |s: &mut App, _, on| s.scope.monitoring.prefs.enabled = on,
        ),
        page::switch(
            cx,
            "mon-hud",
            "Show top-right frame stats HUD",
            "Overlay live FPS and ms/frame in the top-right corner of the desktop window.",
            p.show_hud_overlay,
            |s: &mut App, _, on| s.scope.monitoring.prefs.show_hud_overlay = on,
        ),
        page::switch(
            cx,
            "mon-bg-profile",
            "Background profiling",
            "Continue sampling subsystem counters while the Monitoring view is closed.",
            p.background_profiling,
            |s: &mut App, _, on| s.scope.monitoring.prefs.background_profiling = on,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "mon-budget",
                label: "Frame budget threshold",
                help: "Frames exceeding this duration are flagged as over-budget.",
            },
            &FrameBudgetPreset::ALL.map(|b| (b, b.label())),
            p.frame_budget,
            |s: &mut App, _, v| s.scope.monitoring.prefs.frame_budget = v,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-mon-interval",
            "Subsystem sample interval",
            "How frequently CPU, RSS, PTY, and SQLite WAL counters refresh.",
            interval,
        ),
    ];

    vec![
        Group::new("Live telemetry", telemetry_rows),
        Group::new("Trace recording and slowest frames", trace_rows),
        Group::new("Monitoring preferences", config_rows),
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
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-monitoring-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .loading(st.saving)
                .on_press(|s: &mut App, _| save(s))
                .build(cx),
        ],
    ))
}

//! The Logs section: structured application logging (separate from HTTP proxy traffic),
//! runtime filter directives, secret-redacted ring buffer viewer, and diagnostics bundle export.

use std::collections::BTreeMap;

use domain::{AppLogLevel, AppLogPrefs, DiagnosticsBundle, LOG_CAPACITY_RANGE, LogFilterDirective};
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, col, row};

use crate::App;
use crate::host::now_ms;
use settings_ui::page::{self, Group, Named, Row, Stepper, footer, nudge, status_text};
use ui::{self, Kind, Size, Tokens, space, text};

#[derive(Debug, Default)]
pub(super) struct LogsSettingsState {
    pub loaded: bool,
    pub prefs: AppLogPrefs,
    pub saved: Option<AppLogPrefs>,
    pub saving: bool,
    pub search_query: String,
    pub filter_error: Option<String>,
    pub last_export_path: Option<String>,
}

impl LogsSettingsState {
    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

pub(super) fn load(app: &mut App) {
    if app.scope.logs.loaded {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.scope.logs.loaded = true;
        app.scope.logs.saved = Some(app.scope.logs.prefs.clone());
        return;
    };
    app.scope.logs.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                AppLogPrefs::load(&host.store).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(prefs) => {
                if let Ok(dir) = LogFilterDirective::parse(&prefs.filter_directive) {
                    app.shell.app_logs.set_filter(dir);
                }
                app.shell.app_logs.set_capacity(prefs.ring_capacity);
                app.scope.logs.prefs = prefs.clone();
                app.scope.logs.saved = Some(prefs);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.logs.log_settings", &[("e", &e)]),
            ),
        },
    );
}

fn save(app: &mut App) {
    if app.scope.logs.saving {
        return;
    }
    let prefs = app.scope.logs.prefs.clone().normalized();
    match LogFilterDirective::parse(&prefs.filter_directive) {
        Ok(dir) => {
            app.shell.app_logs.set_filter(dir);
            app.scope.logs.filter_error = None;
        }
        Err(err) => {
            app.scope.logs.filter_error = Some(err.to_string());
            app.toast(Tone::Danger, err.to_string());
            return;
        }
    }
    app.shell.app_logs.set_capacity(prefs.ring_capacity);
    app.scope.logs.prefs = prefs.clone();
    let Some(host) = app.host.clone() else {
        app.scope.logs.saved = Some(prefs);
        return;
    };
    app.scope.logs.saving = true;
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
            app.scope.logs.saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.logs.saved = Some(prefs);
                    app.toast(
                        Tone::Success,
                        app.text("settings.logs.application_log_settings_saved"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("settings.logs.log_settings_not_saved", &[("e", &e)]),
                ),
            }
        },
    );
}

fn export_diagnostics(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(
            Tone::Warning,
            app.text("settings.logs.open_workspace_to_export_diagnostics"),
        );
        return;
    };
    let mut summary = BTreeMap::new();
    summary.insert("tabs_open".to_string(), app.shell.tabs.len().to_string());
    summary.insert(
        "frame_rate_cap".to_string(),
        app.shell.rendering_prefs.frame_rate_cap.label().to_string(),
    );
    let bundle = DiagnosticsBundle::build(
        env!("CARGO_PKG_VERSION"),
        now_ms(),
        app.scope.logs.prefs.filter_directive.clone(),
        &app.shell.app_logs,
        summary,
    );
    let ts = now_ms();
    let rel = format!("diagnostics/penta-diagnostics-{ts}.json");
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let mut bundle = serde_json::to_value(&bundle).map_err(|e| e.to_string())?;
                bundle["crash_reports"] = ::host::diag::dir()
                    .map(::host::diag::report_texts)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(file, text)| serde_json::json!({ "file": file, "text": text }))
                    .collect();
                let json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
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
                app.scope.logs.last_export_path = Some(rel.clone());
                app.toast(
                    Tone::Success,
                    app.format(
                        "settings.logs.exported_redacted_diagnostics_to",
                        &[("rel", &rel)],
                    ),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.logs.diagnostics_export_failed", &[("e", &e)]),
            ),
        },
    );
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let st = &app.scope.logs;
    let p = &st.prefs;
    let d = AppLogPrefs::default();
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (errs, warns, total) = app.shell.app_logs.counts();

    let cap_stepper = Stepper {
        base: "log-capacity",
        shown: cx.format("settings.logs.rows", &[("ring_capacity", &p.ring_capacity)]),
        can_down: p.ring_capacity > LOG_CAPACITY_RANGE.0,
        can_up: p.ring_capacity < LOG_CAPACITY_RANGE.1,
        is_default: p.ring_capacity == d.ring_capacity,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.logs.prefs.ring_capacity,
                false,
                500,
                LOG_CAPACITY_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.logs.prefs.ring_capacity,
                true,
                500,
                LOG_CAPACITY_RANGE,
            )
        },
        |s: &mut App, _| s.scope.logs.prefs.ring_capacity = AppLogPrefs::default().ring_capacity,
    );

    let mut directive_box = col().w_full().gap(space::XS).child(
        ui::field(
            cx,
            "settings-log-directive",
            cx.text("settings.logs.runtime_filter_directive"),
            p.filter_directive.clone(),
        )
        .placeholder("info,proxy=debug,agent=trace")
        .on_change(|s: &mut App, _, v| {
            s.scope.logs.prefs.filter_directive = v;
            s.scope.logs.filter_error = None;
        })
        .build(cx)
        .w_full(),
    );
    if let Some(ref err) = st.filter_error {
        directive_box = directive_box.child(
            text::caption(t, err.clone())
                .color(t.colors.danger)
                .max_lines(2),
        );
    }

    let capture_rows = vec![
        Row::stacked(
            cx,
            "settings-row-log-directive",
            cx.text("settings.logs.filter_directive"),
            cx.text("settings.logs.global_default_level_plus_optional"),
            directive_box,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "log-level",
                label: cx.text("settings.logs.visible_log_level"),
                help: cx.text("settings.logs.highest_verbosity_level_shown_in"),
            },
            &AppLogLevel::ALL.map(|l| (l, super::word(cx, l.label()))),
            p.max_level,
            |s: &mut App, _, v| s.scope.logs.prefs.max_level = v,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-log-capacity",
            cx.text("settings.logs.ring_buffer_capacity"),
            cx.text("settings.logs.maximum_structured_log_entries_kept"),
            cap_stepper,
        ),
        page::switch(
            cx,
            "log-timestamps",
            cx.text("settings.logs.show_timestamps"),
            cx.text("settings.logs.display_millisecond_timestamps_besid"),
            p.show_timestamps,
            |s: &mut App, _, on| s.scope.logs.prefs.show_timestamps = on,
        ),
        page::switch(
            cx,
            "log-write-file",
            cx.text("settings.logs.write_rotating_log_files"),
            cx.text("settings.logs.persist_secret_redacted_jsonl_logs"),
            p.write_to_file,
            |s: &mut App, _, on| s.scope.logs.prefs.write_to_file = on,
        ),
    ];

    let mut action_btns = page::controls(cx)
        .child(ui::tag(
            cx,
            cx.format("settings.logs.err", &[("errs", &errs)]),
            if errs > 0 {
                Tone::Danger
            } else {
                Tone::Neutral
            },
        ))
        .child(ui::tag(
            cx,
            cx.format("settings.logs.warn", &[("warns", &warns)]),
            if warns > 0 {
                Tone::Warning
            } else {
                Tone::Neutral
            },
        ))
        .child(
            ui::button(
                cx,
                "settings-log-test",
                cx.text("settings.logs.log_test"),
                Kind::Quiet,
            )
            .on_press(|s: &mut App, _| {
                s.shell.app_logs.push(
                    now_ms(),
                    AppLogLevel::Info,
                    "penta_desktop::settings",
                    s.text("settings.logs.manual_diagnostic_log_check_recorded"),
                    BTreeMap::new(),
                );
            })
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                "settings-log-clear",
                cx.text("settings.logs.clear"),
                Kind::Quiet,
            )
            .disabled(total == 0)
            .on_press(|s: &mut App, _| s.shell.app_logs.clear())
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                "settings-log-export",
                cx.text("settings.logs.export_bundle"),
                Kind::Primary,
            )
            .on_press(|s: &mut App, _| export_diagnostics(s))
            .build(cx),
        );
    if let Some(host) = &app.host {
        let logs_dir = host.folder.join("diagnostics");
        action_btns = action_btns.child(
            ui::icon_button(
                cx,
                "settings-log-reveal",
                cx.text("settings.logs.show_diagnostics_folder"),
                Builtin::Folder,
            )
            .on_press(move |_: &mut App, a: &mut Act| a.reveal_in_file_manager(logs_dir.clone()))
            .build(cx),
        );
    }
    if let Some(dir) = ::host::diag::dir() {
        action_btns = action_btns.child(
            ui::button(
                cx,
                "settings-log-folder",
                cx.text("settings.logs.open_log_folder"),
                Kind::Quiet,
            )
            .on_press(move |_: &mut App, a: &mut Act| a.reveal_in_file_manager(dir.to_path_buf()))
            .build(cx),
        );
    }

    let mut viewer_rows = vec![
        Row::stacked(
            cx,
            "settings-row-log-actions",
            cx.text("settings.logs.diagnostics_and_buffer"),
            cx.plural(
                "settings.logs.entries_buffered",
                total as f64,
                &[("count", &total)],
            ),
            action_btns,
        ),
        Row::stacked(
            cx,
            "settings-row-log-search",
            cx.text("settings.logs.filter_stream"),
            cx.text("settings.logs.match_target_or_message_text"),
            ui::field(
                cx,
                "settings-log-search",
                cx.text("settings.logs.filter_logs"),
                st.search_query.clone(),
            )
            .placeholder(cx.text("settings.logs.filter_by_subsystem_or_message"))
            .on_change(|s: &mut App, _, v| s.scope.logs.search_query = v)
            .build(cx)
            .w_full(),
        ),
    ];

    let entries = app.shell.app_logs.query(p.max_level, &st.search_query, 12);
    for (idx, entry) in entries.iter().enumerate() {
        let tone = match entry.level {
            AppLogLevel::Error => Tone::Danger,
            AppLogLevel::Warn => Tone::Warning,
            AppLogLevel::Info => Tone::Accent,
            AppLogLevel::Debug | AppLogLevel::Trace => Tone::Neutral,
        };
        let subtitle = if p.show_timestamps {
            format!("[{}] {}", entry.timestamp_ms, entry.message)
        } else {
            entry.message.clone()
        };
        viewer_rows.push(Row::inline(
            cx,
            &format!("settings-row-log-entry-{idx}"),
            &entry.target,
            subtitle,
            row()
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::tag(cx, entry.level.tag(), tone)),
        ));
    }
    if entries.is_empty() {
        viewer_rows.push(Row::inline(
            cx,
            "settings-row-log-empty",
            cx.text("settings.logs.no_matching_log_entries"),
            cx.text("settings.logs.use_log_test_above_or"),
            ui::tag(cx, cx.text("settings.logs.idle"), Tone::Neutral),
        ));
    }

    vec![
        Group::new(cx.text("settings.logs.capture_and_rotation"), capture_rows),
        Group::new(cx.text("settings.logs.live_application_log"), viewer_rows),
    ]
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let st = &app.scope.logs;
    let dirty = st.dirty();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-logs-status",
            if dirty {
                cx.text("settings.logs.unsaved_changes")
            } else {
                cx.text("settings.logs.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-logs-save",
                cx.text("settings.logs.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .loading(st.saving)
            .on_press(|s: &mut App, _| save(s))
            .build(cx),
        ],
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::export_diagnostics;
    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use weft::Runtime;
    use weft::kit::Tone;

    #[test]
    fn an_export_holds_nothing_said_in_the_workspace_left_behind() {
        let temp = tempfile::tempdir().unwrap();
        let a = create_workspace_dir(&temp.path().join("a"), "A").unwrap();
        let b = create_workspace_dir(&temp.path().join("b"), "B").unwrap();
        let mut rt = Runtime::new(App::new(&a, true), crate::view, (1280.0, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        rt.update(|app, _| app.toast(Tone::Danger, "customer-a.example refused".to_string()));
        rt.update(|app, act| app.switch_workspace(act, b));
        rt.update(|app, _| export_diagnostics(app));
        let folder = rt.state().host.as_ref().unwrap().folder.join("diagnostics");
        let file = std::fs::read_dir(folder).unwrap().next().unwrap().unwrap();
        let export = std::fs::read_to_string(file.path()).unwrap();
        assert!(export.contains("Switched workspace to B"), "{export}");
        assert!(!export.contains("customer-a.example"), "{export}");
    }
}

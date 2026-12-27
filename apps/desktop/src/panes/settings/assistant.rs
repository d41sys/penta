//! The Assistant section: self-owned in-app Diagnostic & Debug Assistant for inspecting
//! Penta's own workspace state, memory files, scheduled health checks, and layout undo.

use agent::{
    ASSISTANT_MEMORY_DIR, AppDiagnosticSnapshot, AssistantMemoryStore, AssistantPrefs,
    DiagnosticSchedule, HEARTBEAT_INTERVAL_RANGE_MINS, MemoryFile, ScheduleWhen, WriteMode,
    run_self_diagnostic_report,
};
use domain::AppLogLevel;
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, row};

use super::add_form::add_form;
use crate::App;
use crate::host::now_ms;
use settings_ui::page::{self, Group, Row, Stepper, footer, nudge, status_text};
use ui::{self, Kind, Size, space, text};

#[derive(Debug, Default)]
pub(super) struct AssistantSettingsState {
    pub loaded: bool,
    pub prefs: AssistantPrefs,
    pub saved: Option<AssistantPrefs>,
    pub saving: bool,
    pub schedule: DiagnosticSchedule,
    pub memory_files: usize,
    pub draft_task_title: String,
    pub draft_task_prompt: String,
    pub draft_memory_note: String,
    pub last_report: Option<String>,
}

impl AssistantSettingsState {
    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

pub(super) fn load(app: &mut App) {
    if app.scope.assistant.loaded {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.scope.assistant.loaded = true;
        app.scope.assistant.saved = Some(app.scope.assistant.prefs.clone());
        return;
    };
    app.scope.assistant.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let prefs = AssistantPrefs::load(&host.store).map_err(|e| e.to_string())?;
                let schedule = DiagnosticSchedule::load(&host.store).map_err(|e| e.to_string())?;
                let mem_files = AssistantMemoryStore::open(&host.folder)
                    .map(|m| m.file_count())
                    .unwrap_or(0);
                Ok::<_, String>((prefs, schedule, mem_files))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((prefs, schedule, mem_files)) => {
                app.scope.assistant.prefs = prefs.clone();
                app.scope.assistant.saved = Some(prefs);
                app.scope.assistant.schedule = schedule;
                app.scope.assistant.memory_files = mem_files;
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.assistant.assistant_settings", &[("e", &e)]),
            ),
        },
    );
}

fn persist_schedule(app: &mut App) {
    let sched = app.scope.assistant.schedule.clone();
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                sched.save(&host.store, now_ms()).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if let Err(e) = res {
                app.toast(
                    Tone::Danger,
                    app.format(
                        "settings.assistant.diagnostic_schedule_not_saved",
                        &[("e", &e)],
                    ),
                );
            }
        },
    );
}

fn save_prefs(app: &mut App) {
    if app.scope.assistant.saving {
        return;
    }
    let prefs = app.scope.assistant.prefs.clone().normalized();
    app.scope.assistant.prefs = prefs.clone();
    let Some(host) = app.host.clone() else {
        app.scope.assistant.saved = Some(prefs);
        return;
    };
    app.scope.assistant.saving = true;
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
            app.scope.assistant.saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.assistant.saved = Some(prefs);
                    app.toast(
                        Tone::Success,
                        app.text("settings.assistant.diagnostic_assistant_settings_saved"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format(
                        "settings.assistant.assistant_settings_not_saved",
                        &[("e", &e)],
                    ),
                ),
            }
        },
    );
}

fn run_health_check_now(app: &mut App, task_id: Option<String>) {
    let (errs, warns, _) = app.shell.app_logs.counts();
    let active_pane = app
        .shell
        .active_tab()
        .map(|t| t.focus.title().to_string())
        .unwrap_or_else(|| app.text("settings.assistant.none").to_string());
    let snap = AppDiagnosticSnapshot {
        open_tabs: app.shell.tabs.len(),
        active_pane,
        parked_panes: app.shell.layout_runtime.parked.len(),
        proxy_listening: app.proxy_addr.clone(),
        log_errors: errs,
        log_warnings: warns,
        recent_logs: app.shell.app_logs.query(AppLogLevel::Warn, "", 10),
        perf: app.shell.perf_monitor.summary(),
    };
    let report = run_self_diagnostic_report(&snap);
    app.scope.assistant.last_report = Some(report.clone());
    if let Some(id) = task_id
        && app
            .scope
            .assistant
            .schedule
            .record_run(&id, now_ms(), errs == 0, report.clone())
            .is_ok()
    {
        persist_schedule(app);
    }
    app.toast(
        if errs > 0 {
            Tone::Warning
        } else {
            Tone::Success
        },
        report,
    );
}

fn save_memory_note(app: &mut App) {
    let note = app.scope.assistant.draft_memory_note.trim().to_string();
    if note.is_empty() {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(
            Tone::Warning,
            app.text("settings.assistant.open_workspace_to_write_assistant"),
        );
        return;
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let store = AssistantMemoryStore::open(&host.folder).map_err(|e| e.to_string())?;
                store
                    .memory_write(&MemoryFile::Memory, WriteMode::Append, &note)
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(store.file_count())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(count) => {
                app.scope.assistant.draft_memory_note.clear();
                app.scope.assistant.memory_files = count;
                app.toast(
                    Tone::Success,
                    app.text("settings.assistant.saved_note_to_assistant_memory"),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.assistant.memory_write_failed", &[("e", &e)]),
            ),
        },
    );
}

fn add_scheduled_task(app: &mut App) {
    let title = app.scope.assistant.draft_task_title.clone();
    let prompt = app.scope.assistant.draft_task_prompt.clone();
    match app.scope.assistant.schedule.add_task(
        &title,
        &prompt,
        ScheduleWhen::Every {
            interval_secs: 1800,
        },
    ) {
        Ok(_) => {
            app.scope.assistant.draft_task_title.clear();
            app.scope.assistant.draft_task_prompt.clear();
            persist_schedule(app);
            app.toast(
                Tone::Success,
                app.format(
                    "settings.assistant.scheduled_diagnostic_check",
                    &[("title", &title)],
                ),
            );
        }
        Err(err) => app.toast(Tone::Danger, err.to_string()),
    }
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let st = &app.scope.assistant;
    let p = &st.prefs;
    let d = AssistantPrefs::default();
    let t = cx.theme();

    let hb_stepper = Stepper {
        base: "assistant-heartbeat",
        shown: cx.format(
            "settings.assistant.min",
            &[("heartbeat_interval_mins", &p.heartbeat_interval_mins)],
        ),
        can_down: p.heartbeat_interval_mins > HEARTBEAT_INTERVAL_RANGE_MINS.0,
        can_up: p.heartbeat_interval_mins < HEARTBEAT_INTERVAL_RANGE_MINS.1,
        is_default: p.heartbeat_interval_mins == d.heartbeat_interval_mins,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.assistant.prefs.heartbeat_interval_mins,
                false,
                15,
                HEARTBEAT_INTERVAL_RANGE_MINS,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.assistant.prefs.heartbeat_interval_mins,
                true,
                15,
                HEARTBEAT_INTERVAL_RANGE_MINS,
            )
        },
        |s: &mut App, _| {
            s.scope.assistant.prefs.heartbeat_interval_mins =
                AssistantPrefs::default().heartbeat_interval_mins
        },
    );

    let mut core_rows = vec![
        page::switch(
            cx,
            "assistant-enabled",
            cx.text("settings.assistant.enable_diagnostic_assistant"),
            cx.text("settings.assistant.self_owned_in_app_assistant"),
            p.enabled,
            |s: &mut App, _, on| s.scope.assistant.prefs.enabled = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-assistant-model",
            cx.text("settings.assistant.model_override"),
            cx.text("settings.assistant.optional_model_profile_for_self"),
            ui::field(
                cx,
                "settings-assistant-model",
                cx.text("settings.assistant.model_override"),
                p.model_override.clone(),
            )
            .placeholder(cx.text("settings.assistant.inherit_default"))
            .on_change(|s: &mut App, _, v| s.scope.assistant.prefs.model_override = v)
            .build(cx)
            .w(200.0),
        ),
        page::switch(
            cx,
            "assistant-layout-undo",
            cx.text("settings.assistant.snapshot_layout_before_rearrangement"),
            cx.text("settings.assistant.automatically_capture_restore_snapsh"),
            p.auto_capture_layout_undo,
            |s: &mut App, _, on| s.scope.assistant.prefs.auto_capture_layout_undo = on,
        ),
        Row::inline(
            cx,
            "settings-row-assistant-check-now",
            cx.text("settings.assistant.run_app_self_diagnostic"),
            cx.text("settings.assistant.inspect_active_tabs_proxy_status"),
            ui::button(
                cx,
                "settings-assistant-check-now",
                cx.text("settings.assistant.run_check"),
                Kind::Primary,
            )
            .on_press(|s: &mut App, _| run_health_check_now(s, None))
            .build(cx),
        ),
    ];
    if let Some(ref report) = st.last_report {
        core_rows.push(Row::stacked(
            cx,
            "settings-row-assistant-report",
            cx.text("settings.assistant.latest_diagnostic_summary"),
            cx.text("settings.assistant.read_only_snapshot_produced_by"),
            text::data_muted(t, report.clone()).max_lines(4),
        ));
    }

    let mut mem_btns = row().gap(space::SM).align(Align::Center).child(ui::tag(
        cx,
        cx.plural(
            "settings.assistant.file_count",
            st.memory_files as f64,
            &[("count", &st.memory_files)],
        ),
        Tone::Neutral,
    ));
    if let Some(host) = &app.host {
        let mem_dir = host.folder.join(ASSISTANT_MEMORY_DIR);
        mem_btns = mem_btns.child(
            ui::button(
                cx,
                "settings-assistant-open-mem",
                cx.text("settings.assistant.show_folder"),
                Kind::Quiet,
            )
            .icon(Builtin::Folder)
            .on_press(move |_: &mut App, a: &mut Act| a.reveal_in_file_manager(mem_dir.clone()))
            .build(cx),
        );
    }

    let memory_rows = vec![
        Row::auto(
            cx,
            size,
            "settings-row-assistant-mem-info",
            cx.text("settings.assistant.workspace_memory_files"),
            cx.text("settings.assistant.confined_markdown_store_memory_md"),
            mem_btns,
        ),
        Row::stacked(
            cx,
            "settings-row-assistant-mem-note",
            cx.text("settings.assistant.append_durable_note_to_memory"),
            cx.text("settings.assistant.saved_inside_workspace_confined_assi"),
            add_form(
                cx,
                size,
                vec![(
                    ui::field(
                        cx,
                        "settings-assistant-mem-input",
                        cx.text("settings.assistant.memory_note"),
                        st.draft_memory_note.clone(),
                    )
                    .placeholder(if size == Size::Compact {
                        cx.text("settings.assistant.note_to_remember")
                    } else {
                        cx.text("settings.assistant.remember_to_keep_proxy_port")
                    })
                    .on_change(|s: &mut App, _, v| s.scope.assistant.draft_memory_note = v)
                    .on_submit(|s: &mut App, _| save_memory_note(s))
                    .build(cx),
                    1.0,
                )],
                ui::button(
                    cx,
                    "settings-assistant-mem-save",
                    cx.text("settings.assistant.append"),
                    Kind::Quiet,
                )
                .disabled(st.draft_memory_note.trim().is_empty())
                .on_press(|s: &mut App, _| save_memory_note(s))
                .build(cx),
            ),
        ),
    ];

    let mut sched_rows = vec![
        Row::auto(
            cx,
            size,
            "settings-row-assistant-hb-interval",
            cx.text("settings.assistant.heartbeat_interval"),
            cx.text("settings.assistant.how_often_built_in_heartbeat"),
            hb_stepper,
        ),
        Row::stacked(
            cx,
            "settings-row-assistant-task-add",
            cx.text("settings.assistant.schedule_diagnostic_check"),
            cx.text("settings.assistant.add_recurring_30_minute_self"),
            add_form(
                cx,
                size,
                vec![
                    (
                        ui::field(
                            cx,
                            "settings-assistant-task-title",
                            cx.text("settings.assistant.task_title"),
                            st.draft_task_title.clone(),
                        )
                        .placeholder(cx.text("settings.assistant.log_error_audit"))
                        .on_change(|s: &mut App, _, v| s.scope.assistant.draft_task_title = v)
                        .build(cx),
                        1.0,
                    ),
                    (
                        ui::field(
                            cx,
                            "settings-assistant-task-prompt",
                            cx.text("settings.assistant.checklist_prompt"),
                            st.draft_task_prompt.clone(),
                        )
                        .placeholder(cx.text("settings.assistant.check_logs_for_warnings"))
                        .on_change(|s: &mut App, _, v| s.scope.assistant.draft_task_prompt = v)
                        .build(cx),
                        1.8,
                    ),
                ],
                ui::button(
                    cx,
                    "settings-assistant-task-create",
                    cx.text("settings.assistant.add"),
                    Kind::Primary,
                )
                .disabled(
                    st.draft_task_title.trim().is_empty() || st.draft_task_prompt.trim().is_empty(),
                )
                .on_press(|s: &mut App, _| add_scheduled_task(s))
                .build(cx),
            ),
        ),
    ];

    for (idx, task) in st.schedule.tasks.iter().enumerate() {
        let id_run = task.id.clone();
        let id_pause = task.id.clone();
        let id_del = task.id.clone();
        let paused = task.paused;
        let built_in = task.built_in;
        let runs = task.recent_runs.len();
        let mut btns = row()
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::tag(
                cx,
                if paused {
                    cx.text("settings.assistant.paused")
                } else {
                    cx.text("settings.assistant.active")
                },
                if paused { Tone::Neutral } else { Tone::Success },
            ))
            .child(
                ui::button(
                    cx,
                    &format!("settings-assistant-run-{idx}"),
                    cx.text("settings.assistant.run_now"),
                    Kind::Quiet,
                )
                .on_press(move |s: &mut App, _| run_health_check_now(s, Some(id_run.clone())))
                .build(cx),
            )
            .child(
                ui::button(
                    cx,
                    &format!("settings-assistant-pause-{idx}"),
                    if paused {
                        cx.text("settings.assistant.resume")
                    } else {
                        cx.text("settings.assistant.pause")
                    },
                    Kind::Quiet,
                )
                .on_press(move |s: &mut App, _| {
                    if s.scope
                        .assistant
                        .schedule
                        .set_paused(&id_pause, !paused)
                        .is_ok()
                    {
                        persist_schedule(s);
                    }
                })
                .build(cx),
            );
        if !built_in {
            btns = btns.child(
                ui::icon_button(
                    cx,
                    &format!("settings-assistant-del-{idx}"),
                    cx.text("settings.assistant.delete_task"),
                    Builtin::Close,
                )
                .on_press(move |s: &mut App, _| {
                    if s.scope.assistant.schedule.delete_task(&id_del).is_ok() {
                        persist_schedule(s);
                    }
                })
                .build(cx),
            );
        }
        sched_rows.push(Row::auto(
            cx,
            size,
            &format!("settings-row-assistant-task-{idx}"),
            &task.title,
            cx.plural(
                "settings.assistant.task_runs",
                runs as f64,
                &[("describe", &(task.when.describe())), ("count", &runs)],
            ),
            btns,
        ));
    }

    vec![
        Group::new(
            cx.text("settings.assistant.diagnostic_assistant"),
            core_rows,
        ),
        Group::new(cx.text("settings.assistant.workspace_memory"), memory_rows),
        Group::new(
            cx.text("settings.assistant.scheduled_health_checks"),
            sched_rows,
        ),
    ]
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let st = &app.scope.assistant;
    let dirty = st.dirty();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-assistant-status",
            if dirty {
                cx.text("settings.assistant.unsaved_changes")
            } else {
                cx.text("settings.assistant.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-assistant-save",
                cx.text("settings.assistant.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .loading(st.saving)
            .on_press(|s: &mut App, _| save_prefs(s))
            .build(cx),
        ],
    ))
}

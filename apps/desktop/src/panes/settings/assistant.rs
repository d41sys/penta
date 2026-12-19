//! The Assistant section: self-owned in-app Diagnostic & Debug Assistant for inspecting
//! Penta's own workspace state, memory files, scheduled health checks, and layout undo.

use agent::{
    ASSISTANT_MEMORY_DIR, AppDiagnosticSnapshot, AssistantMemoryStore, AssistantPrefs,
    DiagnosticSchedule, HEARTBEAT_INTERVAL_RANGE_MINS, MemoryFile, ScheduleWhen, WriteMode,
    run_self_diagnostic_report,
};
use domain::AppLogLevel;
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, col, row};

use crate::App;
use crate::host::now_ms;
use settings_ui::page::{self, Group, Row, Stepper, footer, nudge, status_text};
use ui::{self, Kind, Size, Tokens, space, text};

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
            Err(e) => app.toast(Tone::Danger, format!("Assistant settings: {e}")),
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
                app.toast(Tone::Danger, format!("Diagnostic schedule not saved: {e}"));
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
                    app.toast(Tone::Success, "Diagnostic Assistant settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Assistant settings not saved: {e}")),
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
        .unwrap_or_else(|| "None".to_string());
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
        app.toast(Tone::Warning, "Open a workspace to write assistant memory.");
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
                    "Saved note to assistant MEMORY.md (secrets scrubbed).",
                );
            }
            Err(e) => app.toast(Tone::Danger, format!("Memory write failed: {e}")),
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
                format!("Scheduled diagnostic check \u{201c}{title}\u{201d}."),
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
    let tk = Tokens::of(t);

    let hb_stepper = Stepper {
        base: "assistant-heartbeat",
        shown: format!("{} min", p.heartbeat_interval_mins),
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
            "Enable Diagnostic Assistant",
            "Self-owned in-app assistant for inspecting Penta logs, frame stats, workspace health, and layouts.",
            p.enabled,
            |s: &mut App, _, on| s.scope.assistant.prefs.enabled = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-assistant-model",
            "Model override",
            "Optional model profile for self-diagnostics (leave blank to inherit the default Agents model).",
            ui::field(
                cx,
                "settings-assistant-model",
                "Model override",
                p.model_override.clone(),
            )
            .placeholder("Inherit default")
            .on_change(|s: &mut App, _, v| s.scope.assistant.prefs.model_override = v)
            .build(cx)
            .w(200.0),
        ),
        page::switch(
            cx,
            "assistant-layout-undo",
            "Snapshot layout before rearrangement",
            "Automatically capture a restore snapshot before the assistant rearranges tabs or splits.",
            p.auto_capture_layout_undo,
            |s: &mut App, _, on| s.scope.assistant.prefs.auto_capture_layout_undo = on,
        ),
        Row::inline(
            cx,
            "settings-row-assistant-check-now",
            "Run app self-diagnostic",
            "Inspect active tabs, proxy status, buffered app errors, and frame timings right now.",
            ui::button(
                cx,
                "settings-assistant-check-now",
                "Run check",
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
            "Latest diagnostic summary",
            "Read-only snapshot produced by the Diagnostic Assistant.",
            text::data_muted(t, report.clone()).max_lines(4),
        ));
    }

    let mut mem_btns = row().gap(space::SM).align(Align::Center).child(ui::tag(
        cx,
        format!("{} file(s)", st.memory_files),
        Tone::Neutral,
    ));
    if let Some(host) = &app.host {
        let mem_dir = host.folder.join(ASSISTANT_MEMORY_DIR);
        mem_btns = mem_btns.child(
            ui::button(
                cx,
                "settings-assistant-open-mem",
                "Show folder",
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
            "Workspace memory files",
            "Confined Markdown store (MEMORY.md, USER.md, PROFILE.md, HEARTBEAT.md, and daily notes).",
            mem_btns,
        ),
        Row::stacked(
            cx,
            "settings-row-assistant-mem-note",
            "Append durable note to MEMORY.md",
            "Saved inside the workspace-confined assistant directory with automatic secret redaction.",
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "settings-assistant-mem-input",
                        "Memory note",
                        st.draft_memory_note.clone(),
                    )
                    .placeholder("Remember to keep proxy port at 8788 for this workspace")
                    .on_change(|s: &mut App, _, v| s.scope.assistant.draft_memory_note = v)
                    .on_submit(|s: &mut App, _| save_memory_note(s))
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::button(cx, "settings-assistant-mem-save", "Append", Kind::Quiet)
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
            "Heartbeat interval",
            "How often the built-in heartbeat task reviews HEARTBEAT.md and app health.",
            hb_stepper,
        ),
        Row::stacked(
            cx,
            "settings-row-assistant-task-add",
            "Schedule diagnostic check",
            "Add a recurring 30-minute self-check task.",
            col().w_full().gap(space::XS).child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .child(
                        ui::field(
                            cx,
                            "settings-assistant-task-title",
                            "Task title",
                            st.draft_task_title.clone(),
                        )
                        .placeholder("Log error audit")
                        .on_change(|s: &mut App, _, v| s.scope.assistant.draft_task_title = v)
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .child(
                        ui::field(
                            cx,
                            "settings-assistant-task-prompt",
                            "Checklist prompt",
                            st.draft_task_prompt.clone(),
                        )
                        .placeholder("Check logs for warnings")
                        .on_change(|s: &mut App, _, v| s.scope.assistant.draft_task_prompt = v)
                        .build(cx)
                        .grow(1.8)
                        .min_w(0.0),
                    )
                    .child(
                        ui::button(cx, "settings-assistant-task-create", "Add", Kind::Primary)
                            .disabled(
                                st.draft_task_title.trim().is_empty()
                                    || st.draft_task_prompt.trim().is_empty(),
                            )
                            .on_press(|s: &mut App, _| add_scheduled_task(s))
                            .build(cx),
                    ),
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
                if paused { "Paused" } else { "Active" },
                if paused { Tone::Neutral } else { Tone::Success },
            ))
            .child(
                ui::button(
                    cx,
                    &format!("settings-assistant-run-{idx}"),
                    "Run now",
                    Kind::Quiet,
                )
                .on_press(move |s: &mut App, _| run_health_check_now(s, Some(id_run.clone())))
                .build(cx),
            )
            .child(
                ui::button(
                    cx,
                    &format!("settings-assistant-pause-{idx}"),
                    if paused { "Resume" } else { "Pause" },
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
                    "Delete task",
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
            format!("{} ({runs} run(s)).", task.when.describe()),
            btns,
        ));
    }

    vec![
        Group::new("Diagnostic Assistant", core_rows),
        Group::new("Workspace memory", memory_rows),
        Group::new("Scheduled health checks", sched_rows),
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
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-assistant-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .loading(st.saving)
                .on_press(|s: &mut App, _| save_prefs(s))
                .build(cx),
        ],
    ))
}

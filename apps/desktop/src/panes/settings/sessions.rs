//! The Sessions section: named workspace sessions, cross-session pane discovery,
//! and startup/closing/reconnect lifecycle policies.

use domain::{
    CrossSessionClick, SessionLifecyclePrefs, SessionManager, SessionPaneRecord, SessionTabRecord,
};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, row};

use crate::App;
use crate::host::now_ms;
use settings_ui::page::{self, Group, Named, Row, footer, status_text};
use ui::{self, Kind, Size, Tokens, space};

#[derive(Debug, Default)]
pub(super) struct SessionsSettingsState {
    pub loaded: bool,
    pub manager: SessionManager,
    pub prefs: SessionLifecyclePrefs,
    pub saved_prefs: Option<SessionLifecyclePrefs>,
    pub saving: bool,
    pub new_session_name: String,
    pub pane_query: String,
}

impl SessionsSettingsState {
    fn dirty(&self) -> bool {
        self.saved_prefs
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

pub(super) fn load(app: &mut App) {
    if app.scope.sessions.loaded {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.scope.sessions.loaded = true;
        app.scope.sessions.saved_prefs = Some(app.scope.sessions.prefs.clone());
        return;
    };
    app.scope.sessions.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let mgr = SessionManager::load(&host.store).map_err(|e| e.to_string())?;
                let prefs = SessionManager::load_prefs(&host.store).map_err(|e| e.to_string())?;
                Ok::<_, String>((mgr, prefs))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((mgr, prefs)) => {
                app.scope.sessions.manager = mgr;
                app.scope.sessions.prefs = prefs.clone();
                app.scope.sessions.saved_prefs = Some(prefs);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.sessions.session_settings", &[("e", &e)]),
            ),
        },
    );
}

fn persist_manager(app: &mut App) {
    let mgr = app.scope.sessions.manager.clone();
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                mgr.save(&host.store, now_ms()).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if let Err(e) = res {
                app.toast(
                    Tone::Danger,
                    app.format("settings.sessions.sessions_not_saved", &[("e", &e)]),
                );
            }
        },
    );
}

fn save_prefs(app: &mut App, act: &mut weft::Act) {
    if app.scope.sessions.saving {
        return;
    }
    let prefs = app.scope.sessions.prefs.clone();
    act.set_launch_at_login(prefs.start_at_login);
    let Some(host) = app.host.clone() else {
        app.scope.sessions.saved_prefs = Some(prefs);
        return;
    };
    app.scope.sessions.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                SessionManager::save_prefs(&host.store, &prefs, now_ms())
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.sessions.saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.sessions.saved_prefs = Some(prefs);
                    app.toast(
                        Tone::Success,
                        app.text("settings.sessions.session_settings_saved"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("settings.sessions.session_settings_not_saved", &[("e", &e)]),
                ),
            }
        },
    );
}

/// Snapshot the current live `app.shell.tabs` into the outgoing session, switch active session,
/// and swap `app.shell.tabs` to the target session's saved tabs.
fn switch_session_live(app: &mut App, act: &mut weft::Act, target_id: &str) {
    let active_id = app.scope.sessions.manager.active_session_id.clone();
    if active_id == target_id {
        return;
    }
    let live_tabs: Vec<SessionTabRecord> = app
        .shell
        .tabs
        .iter()
        .map(|tab| SessionTabRecord {
            id: format!("tab-{}", tab.id),
            title: tab.title_in(app),
            color_tag: None,
            panes: tab
                .panes()
                .into_iter()
                .map(|p| SessionPaneRecord {
                    pane_id: p.id().to_string(),
                    title: p.title().to_string(),
                    kind: p.id().to_string(),
                    cwd: None,
                    running_command: None,
                })
                .collect(),
            split_ratios: Vec::new(),
            cwd: None,
        })
        .collect();
    if let Some(cur) = app
        .scope
        .sessions
        .manager
        .sessions
        .iter_mut()
        .find(|s| s.id == active_id)
    {
        cur.tabs = live_tabs;
        cur.active_tab = app.shell.active;
        cur.updated_at_ms = now_ms();
    }
    if app.scope.sessions.manager.switch_active(target_id).is_err() {
        return;
    }
    let target_snap = app
        .scope
        .sessions
        .manager
        .sessions
        .iter()
        .find(|s| s.id == target_id)
        .map(|s| {
            let tab_panes: Vec<Vec<String>> = s
                .tabs
                .iter()
                .map(|t| t.panes.iter().map(|p| p.kind.clone()).collect())
                .filter(|g: &Vec<String>| !g.is_empty())
                .collect();
            (s.name.clone(), tab_panes, s.active_tab)
        });
    if let Some((name, tab_panes, active_tab)) = target_snap {
        let snap = crate::shell::layout_state::LayoutSnapshot {
            name: name.clone(),
            tab_panes: if tab_panes.is_empty() {
                vec![vec![crate::panes::Pane::History.id().to_string()]]
            } else {
                tab_panes
            },
            active_tab,
            parked_panes: Vec::new(),
            saved_at_ms: now_ms(),
        };
        app.shell.restore_layout_snapshot(&snap);
        app.opened_active(act);
        persist_manager(app);
        app.toast(
            Tone::Success,
            app.format("settings.sessions.switched_to_session", &[("name", &name)]),
        );
    }
}

fn create_session(app: &mut App) {
    let name = app.scope.sessions.new_session_name.trim().to_string();
    match app.scope.sessions.manager.create(&name, None, now_ms()) {
        Ok(_) => {
            app.scope.sessions.new_session_name.clear();
            persist_manager(app);
            app.toast(
                Tone::Success,
                app.format("settings.sessions.created_session", &[("name", &name)]),
            );
        }
        Err(err) => app.toast(Tone::Danger, err.to_string()),
    }
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let st = &app.scope.sessions;
    let p = &st.prefs;
    let tk = Tokens::of(cx.theme());

    let mut session_rows = vec![Row::stacked(
        cx,
        "settings-row-session-new",
        cx.text("settings.sessions.new_workspace_session"),
        cx.text("settings.sessions.create_named_session_with_its"),
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(
                    cx,
                    "settings-session-new-name",
                    cx.text("settings.sessions.session_name"),
                    st.new_session_name.clone(),
                )
                .placeholder(cx.text("settings.sessions.api_audit"))
                .on_change(|s: &mut App, _, v| s.scope.sessions.new_session_name = v)
                .on_submit(|s: &mut App, _| create_session(s))
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .child(
                ui::button(
                    cx,
                    "settings-session-create",
                    cx.text("settings.sessions.create"),
                    Kind::Primary,
                )
                .disabled(st.new_session_name.trim().is_empty())
                .on_press(|s: &mut App, _| create_session(s))
                .build(cx),
            ),
    )];

    for (idx, sess) in st.manager.sessions.iter().enumerate() {
        let is_active = sess.id == st.manager.active_session_id;
        let id_switch = sess.id.clone();
        let id_dup = sess.id.clone();
        let id_del = sess.id.clone();
        let pane_count: usize = sess.tabs.iter().map(|t| t.panes.len()).sum();
        let host_label = sess
            .host_id
            .as_deref()
            .unwrap_or(cx.text("settings.sessions.local"));
        let mut actions_row = row().gap(space::SM).align(Align::Center);
        if is_active {
            actions_row = actions_row.child(ui::tag(
                cx,
                cx.text("settings.sessions.active"),
                Tone::Accent,
            ));
        } else {
            actions_row = actions_row.child(
                ui::button(
                    cx,
                    &format!("settings-session-switch-{idx}"),
                    cx.text("settings.sessions.switch"),
                    Kind::Quiet,
                )
                .on_press(move |s: &mut App, a| {
                    switch_session_live(s, a, &id_switch);
                })
                .build(cx),
            );
        }
        actions_row = actions_row
            .child(
                ui::icon_button(
                    cx,
                    &format!("settings-session-dup-{idx}"),
                    cx.text("settings.sessions.duplicate_session"),
                    Builtin::Copy,
                )
                .on_press(move |s: &mut App, _| {
                    if s.scope
                        .sessions
                        .manager
                        .duplicate(&id_dup, now_ms())
                        .is_ok()
                    {
                        persist_manager(s);
                    }
                })
                .build(cx),
            )
            .child(
                ui::icon_button(
                    cx,
                    &format!("settings-session-del-{idx}"),
                    cx.text("settings.sessions.delete_session"),
                    Builtin::Close,
                )
                .on_press(move |s: &mut App, _| {
                    if s.scope.sessions.manager.delete(&id_del).is_ok() {
                        persist_manager(s);
                    }
                })
                .build(cx),
            );

        session_rows.push(Row::auto(
            cx,
            size,
            &format!("settings-row-session-{idx}"),
            &sess.name,
            cx.format(
                "settings.sessions.counts_on",
                &[
                    (
                        "tabs",
                        &cx.plural(
                            "shell.palette.tab_count",
                            sess.tabs.len() as f64,
                            &[("count", &(sess.tabs.len()))],
                        ),
                    ),
                    (
                        "panes",
                        &cx.plural(
                            "settings.sessions.pane_count",
                            pane_count as f64,
                            &[("count", &pane_count)],
                        ),
                    ),
                    ("host", &host_label),
                ],
            ),
            actions_row,
        ));
    }

    let mut finder_rows = vec![Row::stacked(
        cx,
        "settings-row-session-find",
        cx.text("settings.sessions.find_pane_in_all_sessions"),
        cx.text("settings.sessions.search_tabs_and_panes_across"),
        ui::field(
            cx,
            "settings-session-find-input",
            cx.text("settings.sessions.filter_panes"),
            st.pane_query.clone(),
        )
        .placeholder(cx.text("settings.sessions.search_panes_across_sessions"))
        .on_change(|s: &mut App, _, v| s.scope.sessions.pane_query = v)
        .build(cx)
        .w_full(),
    )];
    let hits = st.manager.find_panes_across_sessions(&st.pane_query);
    for (idx, hit) in hits.iter().take(8).enumerate() {
        let sid = hit.session_id.clone();
        finder_rows.push(Row::inline(
            cx,
            &format!("settings-row-session-hit-{idx}"),
            &hit.pane_title,
            format!("{} / {}", hit.session_name, hit.tab_title),
            ui::button(
                cx,
                &format!("settings-session-hit-open-{idx}"),
                cx.text("settings.sessions.focus"),
                Kind::Quiet,
            )
            .on_press(move |s: &mut App, _| {
                if s.scope.sessions.manager.switch_active(&sid).is_ok() {
                    persist_manager(s);
                }
            })
            .build(cx),
        ));
    }

    let lifecycle_rows = vec![
        page::switch(
            cx,
            "session-restore",
            cx.text("settings.sessions.restore_sessions_on_launch"),
            cx.text("settings.sessions.reopen_saved_workspace_sessions_tabs"),
            p.restore_on_launch,
            |s: &mut App, _, on| s.scope.sessions.prefs.restore_on_launch = on,
        ),
        page::switch(
            cx,
            "session-close-empty",
            cx.text("settings.sessions.close_empty_sessions"),
            cx.text("settings.sessions.automatically_close_workspace_sessio"),
            p.close_empty_sessions,
            |s: &mut App, _, on| s.scope.sessions.prefs.close_empty_sessions = on,
        ),
        page::switch(
            cx,
            "session-confirm-close",
            cx.text("settings.sessions.confirm_before_closing_running_tasks"),
            cx.text("settings.sessions.prompt_before_closing_pane_tab"),
            p.confirm_before_closing_running,
            |s: &mut App, _, on| s.scope.sessions.prefs.confirm_before_closing_running = on,
        ),
        page::switch(
            cx,
            "session-keep-alive",
            cx.text("settings.sessions.keep_sessions_alive_in_background"),
            cx.text("settings.sessions.allow_running_session_processes_to"),
            p.keep_sessions_alive_in_background,
            |s: &mut App, _, on| s.scope.sessions.prefs.keep_sessions_alive_in_background = on,
        ),
        page::switch(
            cx,
            "session-start-login",
            cx.text("settings.sessions.start_background_session_helper_at"),
            cx.text("settings.sessions.initialize_workspace_session_persist"),
            p.start_at_login,
            |s: &mut App, _, on| s.scope.sessions.prefs.start_at_login = on,
        ),
        page::switch(
            cx,
            "session-tray-icon",
            cx.text("settings.sessions.show_menu_bar_tray_icon"),
            cx.text("settings.sessions.keep_quick_session_status_and"),
            p.show_tray_icon,
            |s: &mut App, _, on| s.scope.sessions.prefs.show_tray_icon = on,
        ),
        page::switch(
            cx,
            "session-reconnect-hosts",
            cx.text("settings.sessions.reconnect_remote_hosts_on_launch"),
            cx.text("settings.sessions.automatically_reconnect_saved_remote"),
            p.reconnect_remote_hosts_on_launch,
            |s: &mut App, _, on| s.scope.sessions.prefs.reconnect_remote_hosts_on_launch = on,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "session-cross-click",
                label: cx.text("settings.sessions.clicking_another_sessions_tab"),
                help: cx.text("settings.sessions.what_happens_when_activating_tab"),
            },
            &CrossSessionClick::ALL.map(|c| (c, super::word(cx, c.label()))),
            p.cross_session_tab_click,
            |s: &mut App, _, v| s.scope.sessions.prefs.cross_session_tab_click = v,
        ),
    ];

    vec![
        Group::new(
            cx.text("settings.sessions.workspace_sessions"),
            session_rows,
        ),
        Group::new(
            cx.text("settings.sessions.cross_session_pane_finder"),
            finder_rows,
        ),
        Group::new(
            cx.text("settings.sessions.startup_and_lifecycle"),
            lifecycle_rows,
        ),
    ]
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let st = &app.scope.sessions;
    let dirty = st.dirty();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-sessions-status",
            if dirty {
                cx.text("settings.sessions.unsaved_changes")
            } else {
                cx.text("settings.sessions.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-sessions-save",
                cx.text("settings.sessions.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .loading(st.saving)
            .on_press(|s: &mut App, a| save_prefs(s, a))
            .build(cx),
        ],
    ))
}

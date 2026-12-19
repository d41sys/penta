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
            Err(e) => app.toast(Tone::Danger, format!("Session settings: {e}")),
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
                app.toast(Tone::Danger, format!("Sessions not saved: {e}"));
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
                    app.toast(Tone::Success, "Session settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Session settings not saved: {e}")),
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
            format!("Switched to session \u{201c}{name}\u{201d}."),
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
                format!("Created session \u{201c}{name}\u{201d}."),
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
        "New workspace session",
        "Create a named session with its own tabs, splits, and working directories.",
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(
                    cx,
                    "settings-session-new-name",
                    "Session name",
                    st.new_session_name.clone(),
                )
                .placeholder("API Audit")
                .on_change(|s: &mut App, _, v| s.scope.sessions.new_session_name = v)
                .on_submit(|s: &mut App, _| create_session(s))
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .child(
                ui::button(cx, "settings-session-create", "Create", Kind::Primary)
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
        let host_label = sess.host_id.as_deref().unwrap_or("Local");
        let mut actions_row = row().gap(space::SM).align(Align::Center);
        if is_active {
            actions_row = actions_row.child(ui::tag(cx, "Active", Tone::Accent));
        } else {
            actions_row = actions_row.child(
                ui::button(
                    cx,
                    &format!("settings-session-switch-{idx}"),
                    "Switch",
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
                    "Duplicate session",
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
                    "Delete session",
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
            format!(
                "{} tab(s), {pane_count} pane(s) on {host_label}.",
                sess.tabs.len()
            ),
            actions_row,
        ));
    }

    let mut finder_rows = vec![Row::stacked(
        cx,
        "settings-row-session-find",
        "Find pane in all sessions",
        "Search tabs and panes across every saved workspace session by title, kind, or command.",
        ui::field(
            cx,
            "settings-session-find-input",
            "Filter panes",
            st.pane_query.clone(),
        )
        .placeholder("Search panes across sessions")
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
                "Focus",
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
            "Restore sessions on launch",
            "Reopen saved workspace sessions, tabs, and splits when Penta starts.",
            p.restore_on_launch,
            |s: &mut App, _, on| s.scope.sessions.prefs.restore_on_launch = on,
        ),
        page::switch(
            cx,
            "session-close-empty",
            "Close empty sessions",
            "Automatically close a workspace session once its last tab is closed.",
            p.close_empty_sessions,
            |s: &mut App, _, on| s.scope.sessions.prefs.close_empty_sessions = on,
        ),
        page::switch(
            cx,
            "session-confirm-close",
            "Confirm before closing running tasks",
            "Prompt before closing a pane, tab, or session with an active terminal or proxy task.",
            p.confirm_before_closing_running,
            |s: &mut App, _, on| s.scope.sessions.prefs.confirm_before_closing_running = on,
        ),
        page::switch(
            cx,
            "session-keep-alive",
            "Keep sessions alive in background",
            "Allow running session processes to outlive closing the desktop window.",
            p.keep_sessions_alive_in_background,
            |s: &mut App, _, on| s.scope.sessions.prefs.keep_sessions_alive_in_background = on,
        ),
        page::switch(
            cx,
            "session-start-login",
            "Start background session helper at login",
            "Initialize workspace session persistence automatically when signing in.",
            p.start_at_login,
            |s: &mut App, _, on| s.scope.sessions.prefs.start_at_login = on,
        ),
        page::switch(
            cx,
            "session-tray-icon",
            "Show menu bar / tray icon",
            "Keep quick session status and window reopen controls in the OS menu bar.",
            p.show_tray_icon,
            |s: &mut App, _, on| s.scope.sessions.prefs.show_tray_icon = on,
        ),
        page::switch(
            cx,
            "session-reconnect-hosts",
            "Reconnect remote hosts on launch",
            "Automatically reconnect saved remote hosts attached to restored sessions.",
            p.reconnect_remote_hosts_on_launch,
            |s: &mut App, _, on| s.scope.sessions.prefs.reconnect_remote_hosts_on_launch = on,
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "session-cross-click",
                label: "Clicking another session's tab",
                help: "What happens when activating a tab owned by a different session.",
            },
            &CrossSessionClick::ALL.map(|c| (c, c.label())),
            p.cross_session_tab_click,
            |s: &mut App, _, v| s.scope.sessions.prefs.cross_session_tab_click = v,
        ),
    ];

    vec![
        Group::new("Workspace sessions", session_rows),
        Group::new("Cross-session pane finder", finder_rows),
        Group::new("Startup and lifecycle", lifecycle_rows),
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
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-sessions-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .loading(st.saving)
                .on_press(|s: &mut App, a| save_prefs(s, a))
                .build(cx),
        ],
    ))
}

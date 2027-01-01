//! Settings > Agents > Data sent to a model: the switch that keeps this workspace's data local,
//! what it lets through, and the record of what went to a model.

use std::collections::BTreeSet;

use domain::{LetThroughEntry, LocalOnly, ModelSend};
use settings_ui::page::{self, Row};
use weft::kit::Tone;
use weft::{Align, Cx, El, col, row};

use crate::App;
use crate::host::now_ms;
use crate::panes::tools::load_remote_mcp_servers;
use ui::{self, Kind, space};

/// The newest sends the page shows; the export holds every one.
const SHOWN: usize = 5;

#[derive(Debug, Default)]
pub struct State {
    switch: LocalOnly,
    pub(super) new_workspaces: bool,
    sends: Vec<ModelSend>,
    /// The names of the MCP servers of the Tools pane.
    tool_servers: Vec<String>,
    pub(super) draft_host: String,
    /// What would let more leave, waiting for the person's yes.
    pub(super) confirm: Option<Loosen>,
}

#[derive(Debug, Clone)]
pub(super) enum Loosen {
    Off,
    OffForNew,
    Let(LetThroughEntry),
}

pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let sends = host
                    .store
                    .model_sends(SHOWN, false)
                    .map_err(|e| e.to_string())?;
                // A list the Tools pane cannot read either must not hide how the switch stands.
                let servers: Vec<String> = load_remote_mcp_servers(&host.store)
                    .unwrap_or_default()
                    .0
                    .into_iter()
                    .map(|server| server.name)
                    .collect();
                let on_new = domain::new_workspaces_local_only();
                Ok::<_, String>((host.store.local_only(), on_new, sends, servers))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((switch, new_workspaces, sends, tool_servers)) => {
                let state = &mut app.scope.workspace_page.local_only;
                state.switch = switch;
                state.new_workspaces = new_workspaces;
                state.sends = sends;
                state.tool_servers = tool_servers;
                crate::panes::agent::meter::refresh(app);
            }
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

/// Write one change, then show the settings as they are now stored.
fn change(app: &mut App, write: impl FnOnce(&domain::WorkspaceStore) -> Result<(), String>) {
    let Some(host) = app.host.clone() else { return };
    if let Err(e) = write(&host.store) {
        app.toast(Tone::Danger, e);
    }
    load(app);
}

fn let_through(app: &mut App, entry: LetThroughEntry, yes: bool) {
    change(app, |store| {
        store.let_through(&entry, yes).map_err(|e| e.to_string())
    });
}

fn ask(app: &mut App, loosen: Loosen) {
    app.scope.workspace_page.local_only.confirm = Some(loosen);
}

/// A switch of the allow list: letting through is asked about, taking back is not.
fn set_entry(app: &mut App, entry: LetThroughEntry, on: bool) {
    if on {
        ask(app, Loosen::Let(entry));
    } else {
        let_through(app, entry, false);
    }
}

/// The person said yes.
fn start_new_with(app: &mut App, on: bool) {
    change(app, |_| {
        domain::set_new_workspaces_local_only(on).map_err(|e| e.to_string())
    });
}

fn loosen(app: &mut App) {
    let Some(loosen) = app.scope.workspace_page.local_only.confirm.take() else {
        return;
    };
    match loosen {
        Loosen::Off => change(app, |store| {
            store.set_local_only(false).map_err(|e| e.to_string())
        }),
        Loosen::OffForNew => start_new_with(app, false),
        Loosen::Let(entry) => {
            if matches!(entry, LetThroughEntry::Host(_)) {
                app.scope.workspace_page.local_only.draft_host.clear();
            }
            let_through(app, entry, true);
        }
    }
}

/// The question before anything more may leave, naming what.
pub(super) fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(loosen_what) = &app.scope.workspace_page.local_only.confirm else {
        return Vec::new();
    };
    let (title, words, yes) = match loosen_what {
        Loosen::Off => (
            cx.text("settings.local.off_title").to_string(),
            cx.text("settings.local.off_words").to_string(),
            cx.text("settings.local.turn_off"),
        ),
        Loosen::OffForNew => (
            cx.text("settings.local.off_new_title").to_string(),
            cx.text("settings.local.off_new_words").to_string(),
            cx.text("settings.local.turn_off"),
        ),
        Loosen::Let(entry) => {
            let yes = cx.text("settings.local.let_through");
            match entry {
                LetThroughEntry::Host(host) => (
                    cx.format("settings.local.host_title", &[("host", host)]),
                    cx.format("settings.local.host_words", &[("host", host)]),
                    yes,
                ),
                LetThroughEntry::OutsideAgents => (
                    cx.text("settings.local.outside_title").to_string(),
                    cx.text("settings.local.outside_words").to_string(),
                    yes,
                ),
                LetThroughEntry::McpServer(name) => (
                    cx.format("settings.local.mcp_title", &[("name", name)]),
                    cx.format("settings.local.mcp_words", &[("name", name)]),
                    yes,
                ),
            }
        }
    };
    ui::dialog("settings-local-confirm", ui::text::sanitize_display(&title))
        .field(ui::text::body(cx.theme(), ui::text::sanitize_display(&words)).max_lines(8))
        .primary(yes, |app: &mut App, _| loosen(app))
        .danger(true)
        .on_dismiss(|app: &mut App, _| app.scope.workspace_page.local_only.confirm = None)
        .build(cx)
}

fn add_host(app: &mut App) {
    match policy::named_host(&app.scope.workspace_page.local_only.draft_host) {
        Ok(host) => ask(app, Loosen::Let(LetThroughEntry::Host(host))),
        Err(e) => app.toast(Tone::Warning, e),
    }
}

/// The record as JSON, in the workspace folder's `exports`.
fn export(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let rel = format!("exports/model-log-{}.json", now_ms());
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let rows = host
                    .store
                    .model_sends(usize::MAX, false)
                    .map_err(|e| e.to_string())?;
                let json = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
                let root = policy::WorkspaceRoot::open(&host.folder).map_err(|e| e.to_string())?;
                root.write_bytes(&rel, json.as_bytes())
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(rel)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(rel) => app.toast(
                Tone::Success,
                app.format("settings.local.exported", &[("path", &rel)]),
            ),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

/// One line of the record, as the page shows it.
fn line(send: &ModelSend) -> String {
    let at = domain::format_epoch_ms_iso8601(send.at_ms);
    format!(
        "{at}  {}  {}  {}  {}",
        send.outcome, send.feature, send.host, send.model
    )
}

pub(super) fn rows(app: &App, cx: &Cx) -> Vec<Row<App>> {
    let state = &app.scope.workspace_page.local_only;
    let t = cx.theme();
    let switch = &state.switch;
    let mut rows = vec![page::switch(
        cx,
        "local-only",
        cx.text("settings.local.keep"),
        cx.text("settings.local.keep_help"),
        switch.on,
        |app: &mut App, _, on| {
            if on {
                change(app, |store| {
                    store.set_local_only(true).map_err(|e| e.to_string())
                });
            } else {
                ask(app, Loosen::Off);
            }
        },
    )];
    if let Some(problem) = &switch.problem {
        rows.push(Row::stacked(
            cx,
            "settings-row-local-problem",
            cx.text("settings.local.counted_on"),
            cx.text("settings.local.counted_on_help"),
            ui::text::label(t, ui::text::sanitize_display(problem)).max_lines(8),
        ));
    }
    if switch.on {
        let mut hosts = col().w_full().gap(space::SM);
        for (i, host) in switch.allowed.hosts.iter().enumerate() {
            let entry = LetThroughEntry::Host(host.clone());
            hosts = hosts.child(
                row()
                    .key(format!("settings-local-host-{i}"))
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::text::label(t, ui::text::sanitize_display(host)).grow(1.0))
                    .child(
                        ui::button(
                            cx,
                            &format!("settings-local-host-remove-{i}"),
                            cx.text("settings.local.remove"),
                            Kind::Ghost,
                        )
                        .on_press(move |app: &mut App, _| {
                            let_through(app, entry.clone(), false);
                        })
                        .build(cx),
                    ),
            );
        }
        let field = ui::field(
            cx,
            "settings-local-host",
            cx.text("settings.local.hosts"),
            state.draft_host.clone(),
        )
        .placeholder("host:port")
        .on_change(|app: &mut App, _, v| app.scope.workspace_page.local_only.draft_host = v)
        .on_submit(|app: &mut App, _| add_host(app))
        .build(cx)
        .grow(1.0);
        hosts = hosts.child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(field)
                .child(
                    ui::button(
                        cx,
                        "settings-local-host-add",
                        cx.text("settings.local.add"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| add_host(app))
                    .build(cx),
                ),
        );
        rows.push(Row::stacked(
            cx,
            "settings-row-local-hosts",
            cx.text("settings.local.hosts"),
            cx.text("settings.local.hosts_help"),
            hosts,
        ));
        rows.push(page::switch(
            cx,
            "local-outside-agents",
            cx.text("settings.local.outside"),
            cx.text("settings.local.outside_help"),
            switch.allowed.outside_agents,
            |app: &mut App, _, on| set_entry(app, LetThroughEntry::OutsideAgents, on),
        ));
        // The agent's servers, those of the Tools pane, and any named elsewhere.
        let servers: BTreeSet<&str> = app
            .scope
            .agent_wb
            .settings
            .mcp_servers
            .iter()
            .map(|server| server.name.as_str())
            .chain(state.tool_servers.iter().map(String::as_str))
            .chain(switch.allowed.mcp_servers.iter().map(String::as_str))
            .collect();
        for (i, server) in servers.into_iter().enumerate() {
            let name = server.to_string();
            rows.push(page::switch(
                cx,
                &format!("local-mcp-{i}"),
                &cx.format("settings.local.mcp", &[("name", &server)]),
                cx.text("settings.local.mcp_help"),
                switch.allowed.mcp_servers.contains(server),
                move |app: &mut App, _, on| {
                    set_entry(app, LetThroughEntry::McpServer(name.clone()), on);
                },
            ));
        }
    }
    rows.push(page::switch(
        cx,
        "local-new-workspaces",
        cx.text("settings.local.new_workspaces"),
        cx.text("settings.local.new_workspaces_help"),
        state.new_workspaces,
        |app: &mut App, _, on| {
            if on {
                start_new_with(app, true);
            } else {
                ask(app, Loosen::OffForNew);
            }
        },
    ));
    let mut sent = col().w_full().gap(space::SM);
    for send in &state.sends {
        sent = sent.child(ui::text::label(t, ui::text::sanitize_display(line(send))).max_lines(2));
    }
    if state.sends.is_empty() {
        sent = sent.child(ui::text::caption(t, cx.text("settings.local.nothing_sent")));
    } else {
        sent = sent.child(
            row().child(
                ui::button(
                    cx,
                    "settings-local-export",
                    cx.text("settings.local.export"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| export(app))
                .build(cx),
            ),
        );
    }
    rows.push(Row::stacked(
        cx,
        "settings-row-local-sends",
        cx.text("settings.local.sends"),
        cx.text("settings.local.sends_help"),
        sent,
    ));
    rows
}

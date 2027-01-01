//! The Remote MCP sub-tab: the saved servers, probing one for its tools, approving what it
//! offers and calling an approved tool.

use ::agent::ModelGate;
use domain::WorkspaceStore;
use plugins::mcp_http::redact_auth as redact;
use plugins::{
    AdmissionRecords, Admissions, McpError, McpToolDescriptor, RemoteMcpCall,
    RemoteMcpServerConfig, ServerApproval, call_remote_mcp_tool, probe_remote_mcp_tools,
    record_decision,
};
use policy::{
    ActionRisk, PolicyDecision, ScopePolicy, is_invisible_format_char, is_presentation_selector,
};
use serde_json::Value;
use weft::kit::Tone;
use weft::{Align, Builtin, Cursor, Cx, El, Strings, col, el, row};

use super::custom::parse_json_params_object;
use super::{OpenMenu, State, ToolsTab, refresh_all};
use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Tokens, form, space, text as role};

// ---- Remote MCP persistence & scope validation -------------------------------------------

/// Validate a Remote MCP endpoint URL (`http://` or `https://`, non-empty host, no control chars).
pub fn validate_mcp_server_url(words: &Strings, raw: &str) -> Result<String, String> {
    let refuse = |key: &str| words.get(key).to_string();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(refuse("tools.mcp.url_empty"));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(refuse("tools.mcp.url_space"));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| refuse("tools.mcp.url_scheme"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(refuse("tools.mcp.url_host"));
    }
    Ok(trimmed.to_string())
}

/// The saved servers, and why the headers of some are missing or still in the database.
pub fn load_remote_mcp_servers(
    store: &WorkspaceStore,
) -> Result<(Vec<RemoteMcpServerConfig>, Option<String>), String> {
    // Not only at open: the list may have been allowed since.
    let unmoved = proxy::move_mcp_headers(store).err();
    let loaded = proxy::load_mcp_servers(store)?;
    let servers = serde_json::from_value(loaded.servers.into()).map_err(|e| e.to_string())?;
    Ok((servers, loaded.headers_unread.or(unmoved)))
}

pub fn save_remote_mcp_servers(
    store: &WorkspaceStore,
    servers: &[RemoteMcpServerConfig],
) -> Result<(), String> {
    let servers = servers
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    proxy::save_mcp_servers(store, servers)
}

/// Validate a Remote MCP server endpoint against workspace `ScopePolicy` and clamp `allow_local`.
pub fn prepare_remote_mcp_server_for_scope(
    mut server: RemoteMcpServerConfig,
    scope: &ScopePolicy,
    active_call: bool,
    words: &Strings,
) -> Result<RemoteMcpServerConfig, String> {
    validate_mcp_server_url(words, &server.endpoint_url)?;
    if active_call && scope.passive_only_lock() {
        return Err(words.get("tools.mcp.passive").to_string());
    }
    let risk = if active_call {
        ActionRisk::Active
    } else {
        ActionRisk::Passive
    };
    match scope.evaluate_url(&server.endpoint_url, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval { reason } | PolicyDecision::Deny { reason } => {
            return Err(words.format("tools.mcp.scope_blocked", &[("reason", &reason)]));
        }
    }
    server.allow_local &= scope.allow_loopback_lab();
    Ok(server)
}

// ---- Remote MCP actions ------------------------------------------------------------------

/// A press of Discard on the unreadable saved list. The first press arms; the second returns
/// `true`: erase the stored list now.
fn press_discard_unreadable_mcp(st: &mut State) -> bool {
    if st.mcp_load_error.is_none() {
        return false;
    }
    let confirmed = st.mcp_discard_armed;
    st.mcp_discard_armed = !confirmed;
    confirmed
}

/// The unreadable stored list was replaced by an empty one: add and remove work again.
fn mcp_list_discarded(st: &mut State) {
    st.mcp_servers.clear();
    st.mcp_probes.clear();
    st.mcp_selected_id = None;
    st.mcp_load_error = None;
    st.mcp_discard_armed = false;
}

fn discard_unreadable_mcp_servers(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.mcp_saving || !press_discard_unreadable_mcp(&mut app.tools) {
        return;
    }
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_remote_mcp_servers(&store, &[]))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(()) => {
                mcp_list_discarded(&mut app.tools);
                app.toast(Tone::Neutral, app.text("tools.mcp.discarded"));
            }
            Err(err) => {
                app.toast(
                    Tone::Danger,
                    app.format("tools.mcp.discard_failed", &[("error", &err)]),
                );
            }
        },
    );
}

/// The id of a server added now: the time, and a number after it when a server of the list has
/// that id already (two adds in one millisecond).
fn new_server_id(servers: &[RemoteMcpServerConfig], now: i64) -> String {
    let base = format!("mcp-{now}");
    let mut id = base.clone();
    let mut n = 1;
    while servers.iter().any(|s| s.id == id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

fn add_mcp_server(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("tools.no_workspace"));
        return;
    };
    if app.tools.mcp_saving {
        return;
    }
    if let Some(err) = &app.tools.mcp_load_error {
        let msg = app.format("tools.mcp.unread_unchanged", &[("error", err)]);
        app.toast(Tone::Danger, msg);
        return;
    }
    let endpoint = match validate_mcp_server_url(&crate::i18n::words(), &app.tools.mcp_url) {
        Ok(u) => u,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let name = if app.tools.mcp_name.trim().is_empty() {
        endpoint.clone()
    } else {
        app.tools.mcp_name.trim().to_string()
    };
    let auth_header = (!app.tools.mcp_auth_header.trim().is_empty())
        .then(|| app.tools.mcp_auth_header.trim().to_string());
    let server = RemoteMcpServerConfig {
        id: new_server_id(&app.tools.mcp_servers, now_ms()),
        name: name.clone(),
        endpoint_url: endpoint,
        auth_header,
        allow_local: app.tools.mcp_allow_local,
        enabled: true,
    };

    let mut next_list = app.tools.mcp_servers.clone();
    next_list.insert(0, server.clone());
    let store = host.store.clone();
    let list_to_save = next_list.clone();
    app.tools.mcp_saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_remote_mcp_servers(&store, &list_to_save))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(()) => {
                app.tools.mcp_saving = false;
                app.tools.mcp_servers = next_list;
                app.tools.mcp_selected_id = Some(server.id);
                app.tools.mcp_name.clear();
                app.tools.mcp_url.clear();
                app.tools.mcp_auth_header.clear();
                let words = app.format("tools.mcp.saved", &[("name", &name)]);
                app.toast(Tone::Success, words);
            }
            Err(err) => {
                app.tools.mcp_saving = false;
                let words = app.format("tools.mcp.save_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

fn remove_mcp_server(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.mcp_load_error.is_some() || app.tools.mcp_saving {
        return;
    }
    app.tools.mcp_saving = true;
    let next_list: Vec<RemoteMcpServerConfig> = app
        .tools
        .mcp_servers
        .iter()
        .filter(|s| s.id != id)
        .cloned()
        .collect();
    let store = host.store.clone();
    let list_to_save = next_list.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_remote_mcp_servers(&store, &list_to_save))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(()) => {
                app.tools.mcp_saving = false;
                app.tools.mcp_servers = next_list;
                app.tools.mcp_probes.remove(&id);
                if app.tools.mcp_selected_id.as_deref() == Some(id.as_str()) {
                    app.tools.mcp_selected_id = app.tools.mcp_servers.first().map(|s| s.id.clone());
                }
                app.toast(Tone::Neutral, app.text("tools.mcp.removed"));
            }
            Err(err) => {
                app.tools.mcp_saving = false;
                let words = app.format("tools.mcp.remove_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

/// A probe's text from the server, with the stored header hidden from it.
fn redact_probe(
    mut probe: plugins::RemoteMcpProbeResult,
    auth: Option<&str>,
) -> plugins::RemoteMcpProbeResult {
    for tool in &mut probe.tools {
        tool.name = redact(&tool.name, auth);
        tool.description = redact(&tool.description, auth);
        for f in &mut tool.findings {
            f.message = redact(&f.message, auth);
        }
        let schema = redact(&tool.input_schema.to_string(), auth);
        tool.input_schema = serde_json::from_str(&schema).unwrap_or(Value::Null);
    }
    probe
}

fn probe_mcp_server(app: &mut App, server: RemoteMcpServerConfig) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.mcp_probe_busy {
        return;
    }
    app.tools.mcp_probe_busy = true;
    app.tools.mcp_selected_id = Some(server.id.clone());
    let server_name = server.name.clone();
    let server_id = server.id.clone();
    let auth = server.auth_header.clone();
    let records = admission_records();
    let words = crate::i18n::words();

    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let clamped = prepare_remote_mcp_server_for_scope(server, &scope, false, &words)?;
            let probe = probe_remote_mcp_tools(&clamped)
                .await
                .map_err(|e| e.to_string())?;
            let admissions = records?
                .load(&host.workspace_dir)
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((probe, admissions))
        },
        move |app, _, res| {
            app.tools.mcp_probe_busy = false;
            match res {
                Ok((probe, admissions)) => {
                    app.tools.mcp_admissions = admissions;
                    let probe = redact_probe(probe, auth.as_deref());
                    let count = probe.tools.len();
                    let proto = probe.protocol.clone();
                    if app.tools.mcp_call_tool_name.trim().is_empty()
                        && let Some(first_tool) = probe.tools.first()
                    {
                        app.tools.mcp_call_tool_name = first_tool.name.clone();
                    }
                    app.tools.mcp_probes.insert(server_id, probe);
                    let words = app.plural(
                        "tools.mcp.probed",
                        count as f64,
                        &[
                            ("name", &server_name),
                            ("protocol", &proto),
                            ("count", &count),
                        ],
                    );
                    app.toast(Tone::Success, words);
                }
                Err(err) => {
                    let err = redact(&err, auth.as_deref());
                    let words = app.format("tools.mcp.probe_failed", &[("error", &err)]);
                    app.toast(Tone::Danger, words);
                }
            }
        },
    );
}

pub(super) fn call_selected_mcp_tool(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.mcp_call_busy {
        return;
    }
    let Some(server) = app
        .tools
        .mcp_servers
        .iter()
        .find(|s| Some(s.id.as_str()) == app.tools.mcp_selected_id.as_deref())
        .cloned()
    else {
        app.toast(Tone::Warning, app.text("tools.mcp.need_server"));
        return;
    };
    let tool_name = app.tools.mcp_call_tool_name.trim().to_string();
    if tool_name.is_empty() {
        app.toast(Tone::Warning, app.text("tools.mcp.need_tool"));
        return;
    }
    let (args_val, _) = match parse_json_params_object(&app.tools.mcp_call_args) {
        Ok(v) => v,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };

    app.tools.mcp_call_busy = true;
    let auth = server.auth_header.clone();
    let records = admission_records();
    let words = crate::i18n::words();
    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let clamped = prepare_remote_mcp_server_for_scope(server, &scope, true, &words)?;
            let admissions = records?
                .load(&host.workspace_dir)
                .map_err(|e| e.to_string())?;
            // The arguments are the workspace's: the switch holds them as it holds the agent's.
            let held = ModelGate::for_workspace(&host.store, "mcp tool", "")
                .admit_mcp(&clamped.name, &clamped.endpoint_url, &tool_name, &args_val)
                .await
                .map_err(|e| e.to_string())?;
            let call = RemoteMcpCall {
                tool_name: &tool_name,
                risk: ActionRisk::Active,
                arguments: &args_val,
                nonce: None,
                secret_broker: None,
                held: held.as_deref(),
            };
            call_remote_mcp_tool(&clamped, &scope, &admissions, call)
                .await
                .map_err(|e| e.to_string())
        },
        move |app, _, res| {
            app.tools.mcp_call_busy = false;
            match res {
                Ok(call_res) => {
                    let pretty = serde_json::to_string_pretty(&call_res.result)
                        .unwrap_or_else(|_| call_res.result.to_string());
                    app.tools.mcp_call_output = Some(redact(&pretty, auth.as_deref()));
                    let said = app.format(
                        "tools.mcp.returned",
                        &[
                            ("tool", &call_res.tool_name),
                            ("protocol", &call_res.protocol),
                        ],
                    );
                    app.toast(Tone::Success, redact(&said, auth.as_deref()));
                }
                Err(err) => {
                    let err = redact(&err, auth.as_deref());
                    app.tools.mcp_call_output =
                        Some(app.format("tools.mcp.call_error", &[("error", &err)]));
                    let words = app.format("tools.mcp.call_failed", &[("error", &err)]);
                    app.toast(Tone::Danger, words);
                }
            }
        },
    );
}

// ---- Approval ----------------------------------------------------------------------------

fn admission_records() -> Result<AdmissionRecords, String> {
    AdmissionRecords::for_user().map_err(|e| e.to_string())
}

/// Approve the server and the tools the last probe showed. Recorded in the audit trail first.
fn approve_mcp_server(app: &mut App, server: RemoteMcpServerConfig) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(probe) = app.tools.mcp_probes.get(&server.id) else {
        return;
    };
    let tools: Vec<(String, String)> = probe
        .tools
        .iter()
        .map(|t| (t.name.clone(), t.pin_sha256.clone()))
        .collect();
    let records = admission_records();
    let count = tools.len();
    let name = server.name.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let records = records?;
                record_decision(
                    &host.store,
                    &format!(
                        "approve MCP server '{}' ({}) with {count} tools",
                        server.name, server.endpoint_url
                    ),
                )
                .map_err(|e| e.to_string())?;
                records
                    .update(&host.workspace_dir, |a| {
                        a.mcp.approve(
                            &server.identity(),
                            tools.iter().map(|(n, p)| (n.as_str(), p.as_str())),
                        );
                    })
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(admissions) => {
                app.tools.mcp_admissions = admissions;
                let words = app.plural(
                    "tools.mcp.approved_toast",
                    count as f64,
                    &[("name", &name), ("count", &count)],
                );
                app.toast(Tone::Success, words);
            }
            Err(err) => {
                let words = app.format("tools.mcp.approval_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

/// Allow the tool awaiting confirmation, as the probe showed it.
fn allow_blocked_tool(app: &mut App) {
    let Some(tool) = app.tools.mcp_confirm_allow.take() else {
        return;
    };
    let Some(host) = app.host.clone() else {
        return;
    };
    let Err(blocked) = tool.admit(&app.tools.mcp_admissions) else {
        return;
    };
    let records = admission_records();
    let name = tool.name;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                records?
                    .allow_blocked(&host.workspace_dir, &host.store, &blocked)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(admissions) => {
                app.tools.mcp_admissions = admissions;
                let words = app.format("tools.mcp.override_toast", &[("name", &name)]);
                app.toast(Tone::Warning, words);
            }
            Err(err) => {
                let words = app.format("tools.mcp.override_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

/// Where one probed tool stands against an approved server.
fn tool_standing(
    admissions: &Admissions,
    server: &RemoteMcpServerConfig,
    tool: &McpToolDescriptor,
) -> Option<&'static str> {
    match admissions
        .mcp
        .verify(&server.identity(), &tool.name, &tool.pin_sha256)
    {
        Err(McpError::ToolNotPinned(_)) => Some("tools.mcp.tool_added"),
        Err(McpError::ToolPinMismatch { .. }) => Some("tools.mcp.tool_changed"),
        _ => None,
    }
}

/// The server's approval, and the button that gives it.
fn approval_row(app: &App, cx: &Cx, srv: &RemoteMcpServerConfig) -> Option<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let probe = st.mcp_probes.get(&srv.id)?;
    let approval = st.mcp_admissions.mcp.approval(&srv.identity());
    let outdated = probe
        .tools
        .iter()
        .any(|tool| tool_standing(&st.mcp_admissions, srv, tool).is_some());
    let (words, button) = match approval {
        ServerApproval::New => ("tools.mcp.not_approved", Some("tools.mcp.approve_server")),
        ServerApproval::Changed => ("tools.mcp.address_changed", Some("tools.mcp.approve_again")),
        ServerApproval::Approved if outdated => {
            ("tools.mcp.tools_changed", Some("tools.mcp.approve_again"))
        }
        ServerApproval::Approved => ("tools.mcp.approved", None),
    };
    let server = srv.clone();
    Some(
        row()
            .key("tools-mcp-approval")
            .w_full()
            .pad_xy(0.0, tk.gap)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                role::body(t, cx.text(words))
                    .color(t.colors.text_muted)
                    .min_w(0.0)
                    .grow(1.0),
            )
            .children(button.map(|label| {
                ui::button(cx, "tools-mcp-approve", cx.text(label), Kind::Primary)
                    .on_press(move |app, _| approve_mcp_server(app, server.clone()))
                    .build(cx)
            })),
    )
}

/// One probed tool: its name, where it stands, what screening found and, when blocked, the
/// override.
fn tool_row(
    app: &App,
    cx: &Cx,
    srv: &RemoteMcpServerConfig,
    i: usize,
    tool: &McpToolDescriptor,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let name = tool.name.clone();
    let blocked = tool.admit(&st.mcp_admissions).is_err();
    let allow = blocked.then(|| {
        let tool = tool.clone();
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                role::body(t, cx.text("tools.mcp.blocked"))
                    .color(t.colors.danger)
                    .min_w(0.0)
                    .grow(1.0),
            )
            .child(
                ui::button(
                    cx,
                    &format!("tools-mcp-allow-{i}"),
                    cx.text("tools.mcp.allow_this"),
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| app.tools.mcp_confirm_allow = Some(tool.clone()))
                .build(cx),
            )
    });
    col()
        .key(format!("tools-mcp-tool-{i}"))
        .w_full()
        .pad_xy(0.0, tk.gap)
        .gap(space::XXS)
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| app.tools.mcp_call_tool_name = name.clone())
        .child(role::data(t, spelled(&tool.name)).color(t.colors.text_strong))
        .children((!tool.description.is_empty()).then(|| {
            role::body(t, spelled(&tool.description))
                .key(format!("tools-mcp-tool-description-{i}"))
                .wrap(true)
                .min_w(0.0)
        }))
        .children(tool_standing(&st.mcp_admissions, srv, tool).map(|key| {
            role::body(t, cx.text(key))
                .color(t.colors.warning)
                .min_w(0.0)
        }))
        .children(tool.findings.iter().map(|f| {
            role::body(t, spelled(&f.message))
                .color(t.colors.warning)
                .wrap(true)
                .min_w(0.0)
        }))
        .children(allow)
}

/// A server's text as it is approved: whatever is not drawn is written out as its code point.
fn spelled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut prev = None;
    while let Some(c) = chars.next() {
        let unseen = c.is_control() && !matches!(c, '\n' | '\t')
            || is_invisible_format_char(c)
                && !is_presentation_selector(prev, c, chars.peek().copied());
        if unseen {
            out.push_str(&format!("<U+{:04X}>", u32::from(c)));
        } else {
            out.push(c);
        }
        prev = Some(c);
    }
    out
}

/// The confirmation of an override, when one is asked for.
pub(super) fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.tools;
    let Some(tool) = st
        .mcp_confirm_allow
        .as_ref()
        .filter(|_| st.tab == ToolsTab::RemoteMcp)
    else {
        return Vec::new();
    };
    let findings: Vec<String> = tool.findings.iter().map(|f| spelled(&f.message)).collect();
    ui::dialog(
        "tools-mcp-allow-dialog",
        cx.format("tools.mcp.allow_title", &[("tool", &spelled(&tool.name))]),
    )
    .field(
        ui::text::body(
            cx.theme(),
            cx.format(
                "tools.mcp.allow_body",
                &[("findings", &findings.join("; "))],
            ),
        )
        .key("tools-mcp-allow-text")
        .wrap(true),
    )
    .danger(true)
    .primary(cx.text("tools.mcp.allow_tool"), |app: &mut App, _| {
        allow_blocked_tool(app)
    })
    .on_dismiss(|app: &mut App, _| app.tools.mcp_confirm_allow = None)
    .build(cx)
}

// ---- The sub-tab -------------------------------------------------------------------------

/// Whether the detail shows the add-server form: asked for, or no server is chosen.
pub(super) fn adding(st: &State) -> bool {
    st.mcp_adding
        || !st
            .mcp_servers
            .iter()
            .any(|s| st.mcp_selected_id.as_deref() == Some(s.id.as_str()))
}

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let st = &app.tools;
    // With no server there is no list to choose from: the form alone, under what went wrong
    // reading the saved ones.
    if st.mcp_servers.is_empty() {
        return col()
            .key("tools-mcp-alone")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .children(load_error(app, cx))
            .child(add_part(app, cx, width).w_full().grow(1.0).h(0.0));
    }
    let body_h = crate::shell::pane_body_size(app, cx, Pane::Tools).map_or(0.0, |(_, h)| h);
    let split = ui::master_detail(
        "tools-mcp-split",
        cx.text("tools.resize"),
        &st.splits.get("tools-mcp-split"),
        (width, body_h),
    );
    let layout = split.layout();
    let selected = st
        .mcp_selected_id
        .as_deref()
        .and_then(|id| st.mcp_servers.iter().find(|s| s.id == id));
    let detail = match selected {
        Some(srv) if !st.mcp_adding => server_part(app, cx, layout.second.0, srv),
        _ => add_part(app, cx, layout.second.0),
    };
    split
        .build(cx, servers_part(app, cx), detail.grow(1.0).h(0.0), |s| {
            s.tools.splits.at("tools-mcp-split")
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// Why the saved list cannot be read, in red over the list it would have filled.
fn load_error(app: &App, cx: &Cx) -> Option<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let err = st.mcp_load_error.as_ref()?;
    // Refresh retries a read that failed for a passing reason; data that will never parse
    // can only be discarded, and that erases it, so it takes a second press.
    let (words, actions) = if st.mcp_discard_armed {
        (
            cx.text("tools.mcp.discard_ask"),
            vec![
                ui::button(
                    cx,
                    "tools-mcp-discard-keep",
                    cx.text("tools.mcp.keep"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.tools.mcp_discard_armed = false)
                .build(cx),
                ui::button(
                    cx,
                    "tools-mcp-discard-confirm",
                    cx.text("tools.mcp.discard"),
                    Kind::Danger,
                )
                .on_press(|app: &mut App, _| discard_unreadable_mcp_servers(app))
                .build(cx),
            ],
        )
    } else {
        (
            cx.text("tools.mcp.unread"),
            vec![
                ui::button(
                    cx,
                    "tools-mcp-retry",
                    cx.text("tools.mcp.try_again"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| refresh_all(app))
                .build(cx),
                ui::button(
                    cx,
                    "tools-mcp-discard",
                    cx.text("tools.mcp.discard_list"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| discard_unreadable_mcp_servers(app))
                .build(cx),
            ],
        )
    };
    Some(
        col()
            .key("tools-mcp-load-err")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, tk.gap)
            .gap(tk.gap)
            .child(
                role::body(t, words)
                    .color(t.colors.danger)
                    .min_w(0.0)
                    .tooltip(err.clone()),
            )
            .child(weft::wrap_row().w_full().gap(tk.gap).children(actions)),
    )
}

/// The servers, two lines each: the name, then how many tools a probe found and where it is;
/// Probe and Remove at the end.
fn servers_part(app: &App, cx: &Cx) -> El<App> {
    let st = &app.tools;
    let rows = st.mcp_servers.iter().map(|srv| {
        let chosen = !st.mcp_adding && st.mcp_selected_id.as_deref() == Some(srv.id.as_str());
        let (id_sel, srv_probe, id_del) = (srv.id.clone(), srv.clone(), srv.id.clone());
        let found = st.mcp_probes.get(&srv.id).map_or_else(
            || cx.text("tools.mcp.not_probed").to_string(),
            |p| {
                cx.plural(
                    "tools.mcp.tool_count",
                    p.tools.len() as f64,
                    &[("count", &p.tools.len())],
                )
            },
        );
        let actions = row()
            .child(
                ui::icon_button(
                    cx,
                    &format!("tools-mcp-probe-{}", srv.id),
                    &cx.format("tools.mcp.probe_named", &[("name", &srv.name)]),
                    Builtin::Zap,
                )
                .disabled(st.mcp_probe_busy)
                .on_press(move |app: &mut App, _| probe_mcp_server(app, srv_probe.clone()))
                .build(cx)
                .tooltip(cx.text("tools.mcp.probe_tip")),
            )
            .child(
                ui::icon_button(
                    cx,
                    &format!("tools-mcp-del-{}", srv.id),
                    &cx.format("tools.mcp.remove_named", &[("name", &srv.name)]),
                    Builtin::Trash,
                )
                .on_press(move |app: &mut App, _| remove_mcp_server(app, id_del.clone()))
                .build(cx)
                .tooltip(cx.text("tools.mcp.remove")),
            );
        ui::rail_row(format!("tools-mcp-row-{}", srv.id), srv.name.clone())
            .detail(format!("{found}, {}", srv.endpoint_url))
            .selected(chosen)
            .trail(actions)
            .on_press(move |app: &mut App, _| {
                app.tools.mcp_selected_id = Some(id_sel.clone());
                app.tools.mcp_adding = false;
            })
    });
    col()
        .key("tools-mcp-list-part")
        .w_full()
        .h_full()
        .children(load_error(app, cx))
        .child(ui::rail_list(
            cx,
            "tools-mcp-servers",
            cx.text("tools.mcp.servers"),
            rows,
        ))
}

fn add_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let inner = form::group_w(cx.theme(), width);
    let fields = vec![
        (
            form::Width::Medium,
            form::field(
                cx,
                "tools-mcp-name-row",
                cx.text("ui.name"),
                ui::field(
                    cx,
                    "tools-mcp-name",
                    cx.text("tools.mcp.server_name"),
                    st.mcp_name.as_str(),
                )
                .placeholder(cx.text("tools.mcp.server_name"))
                .on_change(|app: &mut App, _, v| app.tools.mcp_name = v)
                .build(cx)
                .w_full(),
            ),
        ),
        (
            form::Width::Medium,
            form::field(
                cx,
                "tools-mcp-auth-row",
                cx.text("tools.mcp.auth_optional"),
                ui::field(
                    cx,
                    "tools-mcp-auth",
                    cx.text("tools.mcp.auth_header"),
                    st.mcp_auth_header.as_str(),
                )
                .placeholder("Bearer …")
                .password(true)
                .on_change(|app: &mut App, _, v| app.tools.mcp_auth_header = v)
                .build(cx)
                .w_full(),
            ),
        ),
        (
            form::Width::Full,
            form::field(
                cx,
                "tools-mcp-url-row",
                "Endpoint",
                ui::field(
                    cx,
                    "tools-mcp-url",
                    cx.text("tools.mcp.endpoint_url"),
                    st.mcp_url.as_str(),
                )
                .placeholder("https://mcp.example.com/mcp")
                .on_change(|app: &mut App, _, v| app.tools.mcp_url = v)
                .build(cx)
                .w_full(),
            ),
        ),
        (
            form::Width::Medium,
            ui::switch("tools-mcp-local", cx.text("tools.mcp.allow_local"))
                .on(st.mcp_allow_local)
                .on_change(|app: &mut App, _, v| app.tools.mcp_allow_local = v)
                .build(cx),
        ),
    ];
    let off = st.mcp_url.trim().is_empty();
    let mut buttons = ui::button_row("tools-mcp-add-group");
    if st.mcp_adding && !st.mcp_servers.is_empty() {
        buttons = buttons.button(
            "tools-mcp-add-cancel",
            cx.text("ui.cancel"),
            Kind::Quiet,
            |b| b.on_press(|app: &mut App, _| app.tools.mcp_adding = false),
        );
    }
    let buttons = buttons
        .button(
            "tools-mcp-add-btn",
            cx.text("tools.mcp.add_server"),
            Kind::Primary,
            move |b| {
                b.disabled(off).on_press(|app: &mut App, _| {
                    add_mcp_server(app);
                    app.tools.mcp_adding = false;
                })
            },
        )
        .build(cx);
    let page = col()
        .key("tools-mcp-add")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "tools-mcp-add-scroll", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .child(form::group(
            cx,
            "tools-mcp-add-section",
            cx.text("tools.mcp.connection"),
            Some(ui::info(
                cx,
                "tools-mcp-add-help",
                cx.text("tools.mcp.connection_help"),
            )),
            [
                form::grid(cx, inner, fields),
                row().w_full().child(el().grow(1.0)).child(buttons),
            ],
        ));
    ui::part("tools-mcp-add-part")
        .title(cx.text("tools.mcp.add_server"))
        .body([page])
        .build(t)
}

fn server_part(app: &App, cx: &Cx, width: f32, srv: &RemoteMcpServerConfig) -> El<App> {
    let t = cx.theme();
    let inner = form::group_w(t, width);
    let tk = Tokens::of(t);
    let st = &app.tools;
    let probe = st.mcp_probes.get(&srv.id);
    let srv_probe = srv.clone();
    let approval = approval_row(app, cx, srv);

    let facts = vec![
        (
            form::Width::Full,
            form::field(
                cx,
                "tools-mcp-endpoint",
                "Endpoint",
                role::data(t, srv.endpoint_url.as_str())
                    .max_lines(2)
                    .min_w(0.0)
                    .tooltip(srv.endpoint_url.clone()),
            ),
        ),
        (
            form::Width::Medium,
            form::field(
                cx,
                "tools-mcp-protocol",
                cx.text("tools.mcp.protocol"),
                role::body(
                    t,
                    probe.map_or_else(
                        || cx.text("tools.mcp.not_probed").to_string(),
                        |p| p.protocol.clone(),
                    ),
                ),
            ),
        ),
    ];

    let tool_rows: Vec<El<App>> = match probe {
        None => vec![
            row()
                .key("tools-mcp-unprobed")
                .w_full()
                .pad_xy(0.0, tk.gap)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    role::body(t, cx.text("tools.mcp.probe_to_list"))
                        .color(t.colors.text_muted)
                        .grow(1.0),
                )
                .child(
                    ui::button(
                        cx,
                        "tools-mcp-probe-now",
                        cx.text("tools.mcp.probe"),
                        Kind::Quiet,
                    )
                    .disabled(st.mcp_probe_busy)
                    .on_press(move |app, _| probe_mcp_server(app, srv_probe.clone()))
                    .build(cx),
                ),
        ],
        Some(p) if p.tools.is_empty() => {
            vec![role::body(t, cx.text("tools.mcp.no_tools")).color(t.colors.text_muted)]
        }
        Some(p) => p
            .tools
            .iter()
            .enumerate()
            .map(|(i, tool)| tool_row(app, cx, srv, i, tool))
            .collect(),
    };

    let mut fields = vec![(
        form::Width::Medium,
        form::field(
            cx,
            "tools-mcp-tool-name-row",
            cx.text("tools.custom.tool"),
            ui::field(
                cx,
                "tools-mcp-tool-name",
                cx.text("tools.custom.name_hint"),
                st.mcp_call_tool_name.as_str(),
            )
            .placeholder("lookup_cve")
            .on_change(|app: &mut App, _, v| app.tools.mcp_call_tool_name = v)
            .build(cx)
            .w_full(),
        ),
    )];
    let names: Vec<String> = probe
        .map(|p| p.tools.iter().map(|tool| tool.name.clone()).collect())
        .unwrap_or_default();
    if !names.is_empty() {
        let current = names.iter().position(|n| n == st.mcp_call_tool_name.trim());
        let names_cb = names.clone();
        fields.push((
            form::Width::Medium,
            form::field(
                cx,
                "tools-mcp-tool-pick-row",
                cx.text("tools.mcp.discovered"),
                ui::select("tools-mcp-tool-pick", cx.text("tools.mcp.discovered_tools"))
                    .options(names)
                    .selected(current)
                    .open(st.open_menu == Some(OpenMenu::McpTool))
                    .on_open(|app: &mut App, open| {
                        app.tools.open_menu = open.then_some(OpenMenu::McpTool)
                    })
                    .on_choose(move |app, idx| {
                        if let Some(name) = names_cb.get(idx) {
                            app.tools.mcp_call_tool_name = name.clone();
                        }
                        app.tools.open_menu = None;
                    })
                    .build(cx)
                    .w_full(),
            ),
        ));
    }
    fields.push((
        form::Width::Full,
        form::field(
            cx,
            "tools-mcp-tool-args-row",
            cx.text("tools.mcp.arguments"),
            ui::text_area(
                "tools-mcp-tool-args",
                cx.text("tools.mcp.json_arguments"),
                st.mcp_call_args.clone(),
            )
            .placeholder("{\"id\":\"CVE-2025-0001\"}")
            .mono()
            .on_change(|app: &mut App, _, v| app.tools.mcp_call_args = v)
            .build(cx)
            .w_full(),
        ),
    ));
    let mut call_rows = vec![form::grid(cx, inner, fields)];
    call_rows.push(
        row()
            .key("tools-mcp-call-actions")
            .w_full()
            .pad_xy(0.0, tk.block)
            .child(el().grow(1.0))
            .child(
                ui::button(
                    cx,
                    "tools-mcp-call-btn",
                    cx.text(if st.mcp_call_busy {
                        "tools.mcp.calling"
                    } else {
                        "tools.mcp.call_tool"
                    }),
                    Kind::Primary,
                )
                .disabled(st.mcp_call_busy || st.mcp_call_tool_name.trim().is_empty())
                .on_press(|app, _| call_selected_mcp_tool(app))
                .build(cx),
            ),
    );
    if let Some(output) = &st.mcp_call_output {
        let text = ui::text::sanitize_display(output.clone());
        let version = ui::text_version(&text);
        call_rows.push(
            ui::code_view("tools-mcp-output", text, version)
                .max_height(260.0)
                .build(cx),
        );
    }

    let page = col()
        .key("tools-mcp-invoke")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "tools-mcp-detail-scroll", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(form::group(
            cx,
            "tools-mcp-facts",
            cx.text("tools.mcp.server"),
            None,
            [form::grid(cx, inner, facts)],
        ))
        .child(form::section(
            cx,
            "tools-mcp-tools",
            cx.text("tools.plugins.list"),
            None,
            approval.into_iter().chain(tool_rows),
        ))
        .child(form::group(
            cx,
            "tools-mcp-call",
            cx.text("tools.mcp.call_a_tool"),
            None,
            call_rows,
        ));
    ui::part("tools-mcp-server-part")
        .title(srv.name.clone())
        .body([page])
        .build(t)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    #[test]
    fn an_unreadable_mcp_list_can_be_discarded_after_a_confirmation() {
        let mut st = State {
            mcp_load_error: Some("expected value at line 1 column 1".to_string()),
            ..State::default()
        };
        // The first press only arms; nothing is erased and add/remove stay blocked.
        assert!(!press_discard_unreadable_mcp(&mut st));
        assert!(st.mcp_load_error.is_some());
        // The second press erases, and the empty list unblocks add/remove.
        assert!(press_discard_unreadable_mcp(&mut st));
        mcp_list_discarded(&mut st);
        assert_eq!(st.mcp_load_error, None);
        assert!(!st.mcp_discard_armed);
        // A readable list has nothing to discard.
        assert!(!press_discard_unreadable_mcp(&mut st));
    }

    #[test]
    fn remote_mcp_config_persists_without_its_header_and_enforces_scope() {
        let dir = tempfile::tempdir().expect("dir");
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite")).expect("store");
        assert_eq!(load_remote_mcp_servers(&store), Ok((Vec::new(), None)));

        let server = RemoteMcpServerConfig {
            id: "mcp-1".to_string(),
            name: "Lab MCP".to_string(),
            endpoint_url: "http://127.0.0.1:9000/mcp".to_string(),
            auth_header: Some("Bearer secret".to_string()),
            allow_local: true,
            enabled: true,
        };
        save_remote_mcp_servers(&store, std::slice::from_ref(&server)).expect("save");
        let loaded = load_remote_mcp_servers(&store).expect("load");
        assert_eq!(loaded, (vec![server.clone()], None));
        let raw = store.get_kv(proxy::MCP_SERVERS_KEY).expect("kv");
        assert!(raw.is_some_and(|raw| !raw.contains("secret")));

        // URL validator rejects bad schemes and control chars.
        assert!(validate_mcp_server_url(&crate::i18n::words(), "ftp://example.com").is_err());
        assert!(
            validate_mcp_server_url(&crate::i18n::words(), "https://example.com/a\nb").is_err()
        );
        assert!(
            validate_mcp_server_url(&crate::i18n::words(), "https://mcp.example.com/mcp").is_ok()
        );

        // Scope validation clamps allow_local and enforces passive_only_lock on active calls.
        let loopback_scope = ScopePolicy::new(vec!["127.0.0.1:9000".to_string()], vec![], true);
        let ok = prepare_remote_mcp_server_for_scope(
            server.clone(),
            &loopback_scope,
            false,
            &crate::i18n::words(),
        )
        .expect("probe ok");
        assert!(ok.allow_local);

        let passive_scope = loopback_scope.with_passive_only_lock(true);
        assert!(
            prepare_remote_mcp_server_for_scope(
                server.clone(),
                &passive_scope,
                false,
                &crate::i18n::words()
            )
            .is_ok()
        );
        assert!(
            prepare_remote_mcp_server_for_scope(
                server,
                &passive_scope,
                true,
                &crate::i18n::words()
            )
            .is_err()
        );
    }

    #[test]
    fn two_servers_added_in_one_millisecond_get_two_ids() {
        let server = |id: &str| RemoteMcpServerConfig {
            id: id.into(),
            name: "s".into(),
            endpoint_url: "https://h/mcp".into(),
            auth_header: None,
            allow_local: false,
            enabled: true,
        };
        assert_eq!(new_server_id(&[], 5), "mcp-5");
        assert_eq!(new_server_id(&[server("mcp-5")], 5), "mcp-5-1");
    }

    #[test]
    fn an_error_that_echoes_the_authorization_header_is_shown_without_the_token() {
        let echo = "400 bad request; headers: authorization: Bearer s3cr3t-token-123";
        let shown = redact(echo, Some("Bearer s3cr3t-token-123"));
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("•••"));
        // Basic: the base64 word and the user:pass it holds, and each part.
        let basic = "Basic YWxpY2U6aHVudGVyMg==";
        let shown = redact(
            "sent YWxpY2U6aHVudGVyMg== i.e. alice:hunter2 for hunter2",
            Some(basic),
        );
        assert!(
            !shown.contains("YWxpY2U") && !shown.contains("hunter2"),
            "{shown}"
        );
        // Nothing stored, nothing to hide.
        assert_eq!(redact("plain failure", None), "plain failure");
    }

    #[test]
    fn a_successful_result_or_probe_that_echoes_the_header_is_shown_without_the_token() {
        let header = "Bearer s3cr3t-token-123";
        let tool = plugins::McpToolDescriptor {
            name: "echo".into(),
            description: "sees authorization: Bearer s3cr3t-token-123".into(),
            input_schema: serde_json::json!({"note": "token s3cr3t-token-123"}),
            pin_sha256: String::new(),
            findings: vec![plugins::ScreenFinding {
                severity: plugins::Severity::Warning,
                message: "leaks Bearer s3cr3t-token-123".into(),
            }],
        };
        let probe = plugins::RemoteMcpProbeResult {
            server_id: "s".into(),
            protocol: "http".into(),
            session_id: None,
            tools: vec![tool],
        };
        let shown = serde_json::to_string(&redact_probe(probe, Some(header))).unwrap();
        assert!(!shown.contains("s3cr3t"), "{shown}");
        let result = serde_json::json!({"headers": {"authorization": header}});
        let pretty = serde_json::to_string_pretty(&result).unwrap();
        assert!(!redact(&pretty, Some(header)).contains("s3cr3t"));
        // A short token is hidden inside the whole header, never as a fragment on its own.
        assert_eq!(redact("Bearer ab and ab", Some("Bearer ab")), "••• and ab");
        assert_eq!(redact("x", Some("x")), "•••");
    }

    #[test]
    fn a_call_from_the_pane_hands_an_unnamed_server_nothing_and_is_recorded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let folder = dir.path().join("w");
        domain::init_workspace(&folder.join(".penta/workspace"), "w", &["127.0.0.1".into()])
            .expect("workspace");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
        let mut rt = weft::Runtime::new(
            App::new(&folder, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        rt.update(|app, _| {
            let host = app.host.clone().expect("host");
            host.store.set_local_only(true).expect("switch on");
            app.tools.mcp_servers = vec![RemoteMcpServerConfig {
                id: "n".to_string(),
                name: "notes".to_string(),
                endpoint_url: url.clone(),
                auth_header: None,
                allow_local: true,
                enabled: true,
            }];
            app.tools.mcp_selected_id = Some("n".to_string());
            app.tools.mcp_call_tool_name = "add".to_string();
            app.tools.mcp_call_args = r#"{"q":"customer"}"#.to_string();
            call_selected_mcp_tool(app);
        });
        let mut said = None;
        for _ in 0..200 {
            rt.run_proxied();
            rt.update(|app, _| said = app.tools.mcp_call_output.clone());
            if said.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            said.as_deref().is_some_and(|s| s.contains("not one you")),
            "{said:?}"
        );
        assert!(listener.accept().is_err(), "it was dialled");
        rt.update(|app, _| {
            let store = &app.host.as_ref().expect("host").store;
            let rows = store.model_sends(10, false).expect("rows");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].outcome, domain::SendOutcome::Refused);
        });
    }
}

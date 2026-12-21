//! The Agents section: where the models run, how far a run may go, how wide the chat is, the
//! credential vault and the rules that keep the agent inside the engagement.

use agent::{AgentPlacement, AgentWorkbenchSettings, McpTransport, THOUGHT_LINES_RANGE};
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, row};

use super::{agent_page, change, workspace_page};
use crate::App;
use crate::host::now_ms;
use crate::panes::agent::limits::{HISTORY_RANGE, RunLimits, TOKENS_RANGE, TURNS_RANGE};
use crate::shell::appearance::ChatWidth;
use settings_ui::page::{self, Group, Named, Row, Stepper, footer, nudge, status_text};
use ui::{self, Kind, Size, Tokens, space};

#[derive(Debug, Default)]
pub(super) struct AgentWorkbenchUiState {
    pub loaded: bool,
    pub settings: AgentWorkbenchSettings,
    pub saved: Option<AgentWorkbenchSettings>,
    pub saving: bool,
    pub draft_agent_name: String,
    pub draft_agent_cmd: String,
    pub draft_mcp_name: String,
    pub draft_mcp_target: String,
    pub draft_mcp_env: String,
    pub draft_web_search: String,
}

impl AgentWorkbenchUiState {
    fn dirty(&self) -> bool {
        self.saved.as_ref().is_some_and(|s| *s != self.settings)
    }
}

pub(super) fn load(app: &mut App) {
    if !app.scope.agent_page.loaded {
        agent_page::load_agent_page(app);
    }
    workspace_page::load(app);
    if !app.scope.agent_wb.loaded {
        app.scope.agent_wb.loaded = true;
        if let Some(host) = app.host.clone() {
            app.spawn(
                async move {
                    tokio::task::spawn_blocking(move || {
                        AgentWorkbenchSettings::load(&host.store).map_err(|e| e.to_string())
                    })
                    .await
                    .map_err(|e| e.to_string())?
                },
                |app, _, res| match res {
                    Ok(cfg) => {
                        app.scope.agent_wb.settings = cfg.clone();
                        app.scope.agent_wb.saved = Some(cfg);
                    }
                    Err(e) => app.toast(Tone::Danger, format!("Agent workbench settings: {e}")),
                },
            );
        } else {
            app.scope.agent_wb.saved = Some(app.scope.agent_wb.settings.clone());
        }
    }
}

fn save_workbench(app: &mut App) {
    if app.scope.agent_wb.saving {
        return;
    }
    let cfg = app.scope.agent_wb.settings.clone().normalized();
    app.scope.agent_wb.settings = cfg.clone();
    let Some(host) = app.host.clone() else {
        app.scope.agent_wb.saved = Some(cfg);
        return;
    };
    app.scope.agent_wb.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                cfg.save(&host.store, now_ms()).map_err(|e| e.to_string())?;
                Ok::<_, String>(cfg)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.agent_wb.saving = false;
            match res {
                Ok(cfg) => {
                    app.scope.agent_wb.saved = Some(cfg);
                    app.toast(Tone::Success, "Agent workbench settings saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Agent settings not saved: {e}")),
            }
        },
    );
}

/// A limit's value in words: `600000` as "600k tokens".
pub(super) fn tokens_words(n: u64) -> String {
    if n >= 1_000_000 {
        let m = n as f64 / 1_000_000.0;
        format!("{} M tokens", (m * 10.0).round() / 10.0)
    } else {
        format!("{}k tokens", n / 1_000)
    }
}

/// Saves the run limits `edit` makes of the ones on show, and shows them at once.
fn set_limits(app: &mut App, edit: impl FnOnce(&mut RunLimits)) {
    let Some(host) = app.host.clone() else { return };
    let mut next = app.scope.agent_page.limits.unwrap_or_default();
    edit(&mut next);
    app.scope.agent_page.limits = Some(next);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || next.save(&host.store, now_ms()))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if let Err(e) = res {
                app.toast(Tone::Danger, format!("Run limits not saved: {e}"));
            }
        },
    );
}

/// What a limit's row needs: how to show it, and how to move it.
struct Limit {
    name: Named<'static>,
    shown: String,
    at: (bool, bool, bool),
    step: fn(&mut RunLimits, bool),
    reset: fn(&mut RunLimits),
}

fn limit_row(cx: &Cx, size: Size, l: Limit) -> Row<App> {
    let (can_down, can_up, is_default) = l.at;
    let (step, reset) = (l.step, l.reset);
    let control = Stepper {
        base: l.name.base,
        shown: l.shown,
        can_down,
        can_up,
        is_default,
    }
    .build(
        cx,
        move |s: &mut App, _: &mut Act| set_limits(s, |x| step(x, false)),
        move |s: &mut App, _: &mut Act| set_limits(s, |x| step(x, true)),
        move |s: &mut App, _: &mut Act| set_limits(s, reset),
    );
    Row::auto(
        cx,
        size,
        &format!("settings-row-{}", l.name.base),
        l.name.label,
        l.name.help,
        control,
    )
}

fn limit_rows(app: &App, cx: &Cx, size: Size) -> Vec<Row<App>> {
    let now = app.scope.agent_page.limits.unwrap_or_default();
    let d = RunLimits::default();
    vec![
        limit_row(
            cx,
            size,
            Limit {
                name: Named {
                    base: "limit-turns",
                    label: "Model calls per request",
                    help: "How many times the agent may call the model before it must stop and report.",
                },
                shown: format!("{}", now.turns),
                at: (
                    now.turns > TURNS_RANGE.0,
                    now.turns < TURNS_RANGE.1,
                    now.turns == d.turns,
                ),
                step: |l, up| nudge(&mut l.turns, up, 1, TURNS_RANGE),
                reset: |l| l.turns = RunLimits::default().turns,
            },
        ),
        limit_row(
            cx,
            size,
            Limit {
                name: Named {
                    base: "limit-tokens",
                    label: "Token budget per request",
                    help: "The most the agent may spend on one request, counting what it sends and what it reads back.",
                },
                shown: tokens_words(now.tokens),
                at: (
                    now.tokens > TOKENS_RANGE.0,
                    now.tokens < TOKENS_RANGE.1,
                    now.tokens == d.tokens,
                ),
                step: |l, up| nudge(&mut l.tokens, up, 10_000, TOKENS_RANGE),
                reset: |l| l.tokens = RunLimits::default().tokens,
            },
        ),
        limit_row(
            cx,
            size,
            Limit {
                name: Named {
                    base: "limit-history",
                    label: "Messages kept in context",
                    help: "How many earlier messages go back to the model with each call. More remembers more and costs more.",
                },
                shown: format!("{}", now.history),
                at: (
                    now.history > HISTORY_RANGE.0,
                    now.history < HISTORY_RANGE.1,
                    now.history == d.history,
                ),
                step: |l, up| nudge(&mut l.history, up, 8, HISTORY_RANGE),
                reset: |l| l.history = RunLimits::default().history,
            },
        ),
        limit_row(
            cx,
            size,
            Limit {
                name: Named {
                    base: "limit-goal-turns",
                    label: "Model calls per goal",
                    help: "A goal keeps working until it is done, so it may call the model more often.",
                },
                shown: format!("{}", now.goal_turns),
                at: (
                    now.goal_turns > TURNS_RANGE.0,
                    now.goal_turns < TURNS_RANGE.1,
                    now.goal_turns == d.goal_turns,
                ),
                step: |l, up| nudge(&mut l.goal_turns, up, 5, TURNS_RANGE),
                reset: |l| l.goal_turns = RunLimits::default().goal_turns,
            },
        ),
        limit_row(
            cx,
            size,
            Limit {
                name: Named {
                    base: "limit-goal-tokens",
                    label: "Token budget per goal",
                    help: "The most one goal may spend before it stops.",
                },
                shown: tokens_words(now.goal_tokens),
                at: (
                    now.goal_tokens > TOKENS_RANGE.0,
                    now.goal_tokens < TOKENS_RANGE.1,
                    now.goal_tokens == d.goal_tokens,
                ),
                step: |l, up| nudge(&mut l.goal_tokens, up, 50_000, TOKENS_RANGE),
                reset: |l| l.goal_tokens = RunLimits::default().goal_tokens,
            },
        ),
    ]
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let wb = &app.scope.agent_wb;
    let c = &wb.settings.chat;
    let n = &wb.settings.notifications;
    let tk = Tokens::of(cx.theme());

    let thought_lines = Stepper {
        base: "agent-thought-lines",
        shown: format!("{} lines", c.thought_lines),
        can_down: c.thought_lines > THOUGHT_LINES_RANGE.0,
        can_up: c.thought_lines < THOUGHT_LINES_RANGE.1,
        is_default: c.thought_lines == AgentWorkbenchSettings::default().chat.thought_lines,
    }
    .build(
        cx,
        |s: &mut App, _| {
            nudge(
                &mut s.scope.agent_wb.settings.chat.thought_lines,
                false,
                1,
                THOUGHT_LINES_RANGE,
            )
        },
        |s: &mut App, _| {
            nudge(
                &mut s.scope.agent_wb.settings.chat.thought_lines,
                true,
                1,
                THOUGHT_LINES_RANGE,
            )
        },
        |s: &mut App, _| {
            s.scope.agent_wb.settings.chat.thought_lines =
                AgentWorkbenchSettings::default().chat.thought_lines
        },
    );

    let chat = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "chat-width",
                label: "Chat width",
                help: "How wide the message column grows in a wide Agent pane.",
            },
            &ChatWidth::ALL.map(|w| (w, w.label())),
            app.shell.appearance.chat_width,
            |s: &mut App, act, v| change(s, act, |ap| ap.chat_width = v),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "agent-placement",
                label: "New agent placement",
                help: "Where a newly opened agent pane is placed in the workspace.",
            },
            &AgentPlacement::ALL.map(|p| (p, p.label())),
            c.placement,
            |s: &mut App, _, v| s.scope.agent_wb.settings.chat.placement = v,
        ),
        page::switch(
            cx,
            "agent-fold-thinking",
            "Fold reasoning blocks",
            "Collapse model thinking blocks by default while keeping a summary header visible.",
            c.fold_thinking,
            |s: &mut App, _, on| s.scope.agent_wb.settings.chat.fold_thinking = on,
        ),
        page::switch(
            cx,
            "agent-fold-work",
            "Fold tool call groups",
            "Collapse consecutive tool execution steps into expandable groups.",
            c.fold_work,
            |s: &mut App, _, on| s.scope.agent_wb.settings.chat.fold_work = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-agent-thought-lines",
            "Visible thinking lines",
            "Number of preview lines shown before a reasoning block folds.",
            thought_lines,
        ),
        page::switch(
            cx,
            "agent-keep-composer",
            "Keep composer open",
            "Keep the prompt composer docked while a turn is running so follow-ups can be queued.",
            c.keep_composer_open,
            |s: &mut App, _, on| s.scope.agent_wb.settings.chat.keep_composer_open = on,
        ),
        page::switch(
            cx,
            "agent-context-line",
            "Show context meter line",
            "Display active token usage and workspace context indicators above the composer.",
            c.show_context_line,
            |s: &mut App, _, on| s.scope.agent_wb.settings.chat.show_context_line = on,
        ),
    ];

    let notifications = vec![
        page::switch(
            cx,
            "agent-notify-finish",
            "Notify on turn finished",
            "Show a notification when an agent run finishes its current response.",
            n.notify_turn_finished,
            |s: &mut App, _, on| s.scope.agent_wb.settings.notifications.notify_turn_finished = on,
        ),
        page::switch(
            cx,
            "agent-notify-attention",
            "Notify when attention needed",
            "Alert immediately when an agent pauses waiting for tool or scope approval.",
            n.notify_needs_attention,
            |s: &mut App, _, on| {
                s.scope
                    .agent_wb
                    .settings
                    .notifications
                    .notify_needs_attention = on
            },
        ),
        page::switch(
            cx,
            "agent-notify-bg",
            "Background notifications only",
            "Suppress OS alerts while Penta is the focused frontmost window.",
            n.notify_in_background_only,
            |s: &mut App, _, on| {
                s.scope
                    .agent_wb
                    .settings
                    .notifications
                    .notify_in_background_only = on
            },
        ),
    ];

    let mut custom_rows = vec![Row::stacked(
        cx,
        "settings-row-custom-agent-add",
        "Add custom ACP/stdio agent",
        "Register an external CLI agent speaking ACP over stdio (validated without shell metacharacters).",
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(
                    cx,
                    "settings-custom-agent-name",
                    "Agent name",
                    wb.draft_agent_name.clone(),
                )
                .placeholder("Custom Security Agent")
                .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_agent_name = v)
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .child(
                ui::field(
                    cx,
                    "settings-custom-agent-cmd",
                    "Executable",
                    wb.draft_agent_cmd.clone(),
                )
                .placeholder("my-agent-acp")
                .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_agent_cmd = v)
                .build(cx)
                .grow(1.2)
                .min_w(0.0),
            )
            .child(
                ui::button(cx, "settings-custom-agent-add-btn", "Add", Kind::Primary)
                    .disabled(
                        wb.draft_agent_name.trim().is_empty()
                            || wb.draft_agent_cmd.trim().is_empty(),
                    )
                    .on_press(|s: &mut App, _| {
                        let name = s.scope.agent_wb.draft_agent_name.clone();
                        let cmd = s.scope.agent_wb.draft_agent_cmd.clone();
                        match s.scope.agent_wb.settings.add_custom_agent(
                            &name,
                            &cmd,
                            Vec::new(),
                            true,
                            false,
                        ) {
                            Ok(_) => {
                                s.scope.agent_wb.draft_agent_name.clear();
                                s.scope.agent_wb.draft_agent_cmd.clear();
                            }
                            Err(err) => s.toast(Tone::Danger, err.to_string()),
                        }
                    })
                    .build(cx),
            ),
    )];
    for (idx, agent) in wb.settings.custom_agents.iter().enumerate() {
        custom_rows.push(Row::inline(
            cx,
            &format!("settings-row-custom-agent-{idx}"),
            &agent.name,
            format!("Command: {}", agent.command),
            row()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::switch(format!("settings-custom-agent-on-{idx}"), &agent.name)
                        .hide_label()
                        .on(agent.enabled)
                        .on_change(move |s: &mut App, _, on| {
                            if let Some(a) = s.scope.agent_wb.settings.custom_agents.get_mut(idx) {
                                a.enabled = on;
                            }
                        })
                        .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("settings-custom-agent-del-{idx}"),
                        "Remove agent",
                        Builtin::Close,
                    )
                    .on_press(move |s: &mut App, _| {
                        if idx < s.scope.agent_wb.settings.custom_agents.len() {
                            s.scope.agent_wb.settings.custom_agents.remove(idx);
                        }
                    })
                    .build(cx),
                ),
        ));
    }

    let mut mcp_rows = vec![
        Row::inline(
            cx,
            "settings-row-mcp-pinned-link",
            "Pinned MCP servers (Tools › MCP)",
            "Manage live SHA-256 tool-pinned MCP connections and prompt-injection screening.",
            ui::button(
                cx,
                "settings-mcp-open-tools",
                "Open Tools › MCP",
                Kind::Quiet,
            )
            .icon(Builtin::ExternalLink)
            .on_press(|s: &mut App, a| s.open_pane(a, crate::panes::Pane::Tools))
            .build(cx),
        ),
        Row::stacked(
            cx,
            "settings-row-mcp-add",
            "Add MCP tool server",
            "Enter an https:// (or localhost http://) URL for Streamable HTTP, or an executable name for stdio. Auth uses env var names only.",
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "settings-mcp-name",
                        "Server name",
                        wb.draft_mcp_name.clone(),
                    )
                    .placeholder("Server name")
                    .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_mcp_name = v)
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::field(
                        cx,
                        "settings-mcp-target",
                        "URL or command",
                        wb.draft_mcp_target.clone(),
                    )
                    .placeholder("URL or command")
                    .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_mcp_target = v)
                    .build(cx)
                    .grow(1.4)
                    .min_w(0.0),
                )
                .child(
                    ui::field(
                        cx,
                        "settings-mcp-env",
                        "Auth env var",
                        wb.draft_mcp_env.clone(),
                    )
                    .placeholder("Auth env var")
                    .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_mcp_env = v)
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::button(cx, "settings-mcp-add-btn", "Add", Kind::Primary)
                        .disabled(
                            wb.draft_mcp_name.trim().is_empty()
                                || wb.draft_mcp_target.trim().is_empty(),
                        )
                        .on_press(|s: &mut App, _| {
                            let name = s.scope.agent_wb.draft_mcp_name.clone();
                            let target = s.scope.agent_wb.draft_mcp_target.trim().to_string();
                            let env = s.scope.agent_wb.draft_mcp_env.trim().to_string();
                            let transport = if target.starts_with("http://")
                                || target.starts_with("https://")
                            {
                                McpTransport::StreamableHttp {
                                    url: target,
                                    auth_env_var: (!env.is_empty()).then_some(env),
                                }
                            } else {
                                McpTransport::Stdio {
                                    command: target,
                                    args: Vec::new(),
                                }
                            };
                            match s.scope.agent_wb.settings.add_mcp_server(&name, transport) {
                                Ok(_) => {
                                    s.scope.agent_wb.draft_mcp_name.clear();
                                    s.scope.agent_wb.draft_mcp_target.clear();
                                    s.scope.agent_wb.draft_mcp_env.clear();
                                }
                                Err(err) => s.toast(Tone::Danger, err.to_string()),
                            }
                        })
                        .build(cx),
                ),
        ),
    ];
    for (idx, srv) in wb.settings.mcp_servers.iter().enumerate() {
        let desc = match &srv.transport {
            McpTransport::Stdio { command, .. } => format!("stdio: {command}"),
            McpTransport::StreamableHttp { url, .. } => format!("http: {url}"),
        };
        mcp_rows.push(Row::inline(
            cx,
            &format!("settings-row-mcp-{idx}"),
            &srv.name,
            desc,
            row()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::switch(format!("settings-mcp-on-{idx}"), &srv.name)
                        .hide_label()
                        .on(srv.enabled)
                        .on_change(move |s: &mut App, _, on| {
                            if let Some(m) = s.scope.agent_wb.settings.mcp_servers.get_mut(idx) {
                                m.enabled = on;
                            }
                        })
                        .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("settings-mcp-del-{idx}"),
                        "Remove server",
                        Builtin::Close,
                    )
                    .on_press(move |s: &mut App, _| {
                        if idx < s.scope.agent_wb.settings.mcp_servers.len() {
                            s.scope.agent_wb.settings.mcp_servers.remove(idx);
                        }
                    })
                    .build(cx),
                ),
        ));
    }

    let search_help = match &wb.settings.web_search_url {
        Some(url) => format!(
            "The agent's web_search tool asks {url}. https:// or localhost http://, no credentials in the address."
        ),
        None => "The agent's web_search tool is off. Enter the address of a search service that answers JSON (https:// or localhost http://) to turn it on.".to_string(),
    };
    let web_search_rows = vec![Row::stacked(
        cx,
        "settings-row-web-search",
        "Search service",
        search_help,
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(
                    cx,
                    "settings-web-search-url",
                    "Search service address",
                    wb.draft_web_search.clone(),
                )
                .placeholder("https://search.example/search")
                .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_web_search = v)
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .child(
                ui::button(cx, "settings-web-search-set", "Set", Kind::Primary)
                    .disabled(wb.draft_web_search.trim().is_empty())
                    .on_press(|s: &mut App, _| {
                        let raw = s.scope.agent_wb.draft_web_search.clone();
                        match s.scope.agent_wb.settings.set_web_search_url(&raw) {
                            Ok(()) => s.scope.agent_wb.draft_web_search.clear(),
                            Err(err) => s.toast(Tone::Danger, err.to_string()),
                        }
                    })
                    .build(cx),
            )
            .child(
                ui::button(cx, "settings-web-search-off", "Turn off", Kind::Quiet)
                    .disabled(wb.settings.web_search_url.is_none())
                    .on_press(|s: &mut App, _| {
                        s.scope.agent_wb.draft_web_search.clear();
                        // A blank address clears it.
                        let _ = s.scope.agent_wb.settings.set_web_search_url("");
                    })
                    .build(cx),
            ),
    )];

    vec![
        Group::new("Models", agent_page::model_rows(app, cx)),
        Group::new("Run limits", limit_rows(app, cx, size))
            .notes(["A change applies to the next request, not to one that is running."]),
        Group::new("Chat and presentation", chat),
        Group::new("Notifications", notifications),
        Group::new("Custom agents", custom_rows),
        Group::new("MCP servers", mcp_rows),
        Group::new("Web search", web_search_rows),
        Group::new("Credentials", vec![workspace_page::vault_row(app, cx)]),
        Group::new(
            "Safety",
            vec![
                workspace_page::noise_row(app, cx, size),
                workspace_page::approval_rules_row(app, cx),
            ],
        ),
    ]
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let wb = &app.scope.agent_wb;
    let dirty = wb.dirty();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-agents-status",
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-agents-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .loading(wb.saving)
                .on_press(|s: &mut App, _| save_workbench(s))
                .build(cx),
        ],
    ))
}

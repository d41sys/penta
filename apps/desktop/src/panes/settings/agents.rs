//! The Agents section: where the models run, how far a run may go, how wide the chat is, the
//! credential vault and the rules that keep the agent inside the engagement.

use agent::{AgentPlacement, AgentWorkbenchSettings, McpTransport, THOUGHT_LINES_RANGE};
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, row};

use super::add_form::add_form;
use super::{agent_page, change, workspace_page};
use crate::App;
use crate::host::now_ms;
use crate::panes::agent::limits::{HISTORY_RANGE, RunLimits, TOKENS_RANGE, TURNS_RANGE};
use crate::shell::appearance::ChatWidth;
use settings_ui::page::{self, Group, Named, Row, Stepper, footer, nudge, status_text};
use ui::{self, Kind, Size, space};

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
                    Err(e) => app.toast(
                        Tone::Danger,
                        app.format("settings.agents.agent_workbench_settings", &[("e", &e)]),
                    ),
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
                    app.toast(
                        Tone::Success,
                        app.text("settings.agents.agent_workbench_settings_saved"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("settings.agents.agent_settings_not_saved", &[("e", &e)]),
                ),
            }
        },
    );
}

/// A limit's value in words: `600000` as "600k tokens".
pub(super) fn tokens_words(cx: &Cx, n: u64) -> String {
    if n >= 1_000_000 {
        let m = n as f64 / 1_000_000.0;
        cx.format(
            "settings.agents.millions_of_tokens",
            &[("m", &((m * 10.0).round() / 10.0))],
        )
    } else {
        cx.format(
            "settings.agents.thousands_of_tokens",
            &[("k", &(n / 1_000))],
        )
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
                app.toast(
                    Tone::Danger,
                    app.format("settings.agents.run_limits_not_saved", &[("e", &e)]),
                );
            }
        },
    );
}

/// What a limit's row needs: how to show it, and how to move it.
struct Limit<'a> {
    name: Named<'a>,
    shown: String,
    at: (bool, bool, bool),
    step: fn(&mut RunLimits, bool),
    reset: fn(&mut RunLimits),
}

fn limit_row(cx: &Cx, size: Size, l: Limit<'_>) -> Row<App> {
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
                    label: cx.text("settings.agents.model_calls_per_request"),
                    help: cx.text("settings.agents.how_many_times_agent_may"),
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
                    label: cx.text("settings.agents.token_budget_per_request"),
                    help: cx.text("settings.agents.most_agent_may_spend_on"),
                },
                shown: tokens_words(cx, now.tokens),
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
                    label: cx.text("settings.agents.messages_kept_in_context"),
                    help: cx.text("settings.agents.how_many_earlier_messages_go"),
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
                    label: cx.text("settings.agents.model_calls_per_goal"),
                    help: cx.text("settings.agents.goal_keeps_working_until_it"),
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
                    label: cx.text("settings.agents.token_budget_per_goal"),
                    help: cx.text("settings.agents.most_one_goal_may_spend"),
                },
                shown: tokens_words(cx, now.goal_tokens),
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

    let thought_lines = Stepper {
        base: "agent-thought-lines",
        shown: cx.format(
            "settings.agents.lines",
            &[("thought_lines", &c.thought_lines)],
        ),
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
                label: cx.text("settings.agents.chat_width"),
                help: cx.text("settings.agents.how_wide_message_column_grows"),
            },
            &ChatWidth::ALL.map(|w| (w, cx.text(w.label()))),
            app.shell.appearance.chat_width,
            |s: &mut App, act, v| change(s, act, |ap| ap.chat_width = v),
        ),
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "agent-placement",
                label: cx.text("settings.agents.new_agent_placement"),
                help: cx.text("settings.agents.where_newly_opened_agent_pane"),
            },
            &AgentPlacement::ALL.map(|p| (p, super::word(cx, p.label()))),
            c.placement,
            |s: &mut App, _, v| s.scope.agent_wb.settings.chat.placement = v,
        ),
        page::switch(
            cx,
            "agent-fold-thinking",
            cx.text("settings.agents.fold_reasoning_blocks"),
            cx.text("settings.agents.collapse_model_thinking_blocks_by"),
            c.fold_thinking,
            |s: &mut App, _, on| s.scope.agent_wb.settings.chat.fold_thinking = on,
        ),
        page::switch(
            cx,
            "agent-fold-work",
            cx.text("settings.agents.fold_tool_call_groups"),
            cx.text("settings.agents.collapse_consecutive_tool_execution"),
            c.fold_work,
            |s: &mut App, _, on| s.scope.agent_wb.settings.chat.fold_work = on,
        ),
        Row::auto(
            cx,
            size,
            "settings-row-agent-thought-lines",
            cx.text("settings.agents.visible_thinking_lines"),
            cx.text("settings.agents.number_of_preview_lines_shown"),
            thought_lines,
        ),
        page::switch(
            cx,
            "agent-keep-composer",
            cx.text("settings.agents.keep_composer_open"),
            cx.text("settings.agents.keep_prompt_composer_docked_while"),
            c.keep_composer_open,
            |s: &mut App, _, on| s.scope.agent_wb.settings.chat.keep_composer_open = on,
        ),
        page::switch(
            cx,
            "agent-context-line",
            cx.text("settings.agents.show_context_meter_line"),
            cx.text("settings.agents.display_active_token_usage_and"),
            c.show_context_line,
            |s: &mut App, _, on| s.scope.agent_wb.settings.chat.show_context_line = on,
        ),
    ];

    let notifications = vec![
        page::switch(
            cx,
            "agent-notify-finish",
            cx.text("settings.agents.notify_on_turn_finished"),
            cx.text("settings.agents.show_notification_when_agent_run"),
            n.notify_turn_finished,
            |s: &mut App, _, on| s.scope.agent_wb.settings.notifications.notify_turn_finished = on,
        ),
        page::switch(
            cx,
            "agent-notify-attention",
            cx.text("settings.agents.notify_when_attention_needed"),
            cx.text("settings.agents.alert_immediately_when_agent_pauses"),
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
            cx.text("settings.agents.background_notifications_only"),
            cx.text("settings.agents.suppress_os_alerts_while_penta"),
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
        cx.text("settings.agents.add_custom_acp_stdio_agent"),
        cx.text("settings.agents.register_external_cli_agent_speaking"),
        add_form(
            cx,
            size,
            vec![
                (
                    ui::field(
                        cx,
                        "settings-custom-agent-name",
                        cx.text("settings.agents.agent_name"),
                        wb.draft_agent_name.clone(),
                    )
                    .placeholder(cx.text("settings.agents.custom_security_agent"))
                    .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_agent_name = v)
                    .build(cx),
                    1.0,
                ),
                (
                    ui::field(
                        cx,
                        "settings-custom-agent-cmd",
                        cx.text("settings.agents.executable"),
                        wb.draft_agent_cmd.clone(),
                    )
                    .placeholder("my-agent-acp")
                    .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_agent_cmd = v)
                    .build(cx),
                    1.2,
                ),
            ],
            ui::button(
                cx,
                "settings-custom-agent-add-btn",
                cx.text("settings.agents.add"),
                Kind::Primary,
            )
            .disabled(wb.draft_agent_name.trim().is_empty() || wb.draft_agent_cmd.trim().is_empty())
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
            cx.format("settings.agents.command", &[("command", &agent.command)]),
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
                        cx.text("settings.agents.remove_agent"),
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
        Row::auto(
            cx,
            size,
            "settings-row-mcp-pinned-link",
            cx.text("settings.agents.pinned_mcp_servers_tools_mcp"),
            cx.text("settings.agents.manage_live_sha_256_tool"),
            ui::button(
                cx,
                "settings-mcp-open-tools",
                cx.text("settings.agents.open_tools_mcp"),
                Kind::Quiet,
            )
            .icon(Builtin::ExternalLink)
            .on_press(|s: &mut App, a| s.open_pane(a, crate::panes::Pane::Tools))
            .build(cx),
        ),
        Row::stacked(
            cx,
            "settings-row-mcp-add",
            cx.text("settings.agents.add_mcp_tool_server"),
            cx.text("settings.agents.enter_https_or_localhost_http"),
            add_form(
                cx,
                size,
                vec![
                    (
                        ui::field(
                            cx,
                            "settings-mcp-name",
                            cx.text("settings.agents.server_name"),
                            wb.draft_mcp_name.clone(),
                        )
                        .placeholder(cx.text("settings.agents.server_name"))
                        .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_mcp_name = v)
                        .build(cx),
                        1.0,
                    ),
                    (
                        ui::field(
                            cx,
                            "settings-mcp-target",
                            cx.text("settings.agents.url_or_command"),
                            wb.draft_mcp_target.clone(),
                        )
                        .placeholder(cx.text("settings.agents.url_or_command"))
                        .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_mcp_target = v)
                        .build(cx),
                        1.4,
                    ),
                    (
                        ui::field(
                            cx,
                            "settings-mcp-env",
                            cx.text("settings.agents.auth_env_var"),
                            wb.draft_mcp_env.clone(),
                        )
                        .placeholder(cx.text("settings.agents.auth_env_var"))
                        .on_change(|s: &mut App, _, v| s.scope.agent_wb.draft_mcp_env = v)
                        .build(cx),
                        1.0,
                    ),
                ],
                ui::button(
                    cx,
                    "settings-mcp-add-btn",
                    cx.text("settings.agents.add"),
                    Kind::Primary,
                )
                .disabled(
                    wb.draft_mcp_name.trim().is_empty() || wb.draft_mcp_target.trim().is_empty(),
                )
                .on_press(|s: &mut App, _| {
                    let name = s.scope.agent_wb.draft_mcp_name.clone();
                    let target = s.scope.agent_wb.draft_mcp_target.trim().to_string();
                    let env = s.scope.agent_wb.draft_mcp_env.trim().to_string();
                    let transport =
                        if target.starts_with("http://") || target.starts_with("https://") {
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
            McpTransport::Stdio { command, .. } => {
                cx.format("settings.agents.stdio", &[("command", &command)])
            }
            McpTransport::StreamableHttp { url, .. } => {
                cx.format("settings.agents.http", &[("url", &url)])
            }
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
                        cx.text("settings.agents.remove_server"),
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

    vec![
        Group::new(
            cx.text("settings.agents.models"),
            agent_page::model_rows(app, cx, size),
        ),
        Group::new(
            cx.text("settings.agents.run_limits"),
            limit_rows(app, cx, size),
        )
        .notes([cx.text("settings.agents.change_applies_to_next_request")]),
        Group::new(cx.text("settings.agents.chat_and_presentation"), chat),
        Group::new(cx.text("settings.agents.notifications"), notifications)
            .notes(app.shell.job_ended.refusal(cx)),
        Group::new(cx.text("settings.agents.custom_agents"), custom_rows),
        Group::new(cx.text("settings.agents.mcp_servers"), mcp_rows),
        Group::new(
            cx.text("settings.local.title"),
            super::local_only::rows(app, cx),
        ),
        Group::new(
            cx.text("settings.agents.credentials"),
            vec![workspace_page::vault_row(app, cx)],
        ),
        Group::new(cx.text("settings.agents.safety"), {
            let mut rows = vec![
                workspace_page::noise_row(app, cx, size),
                workspace_page::approval_rules_row(app, cx),
            ];
            rows.extend(super::trust::rows(app, cx));
            rows
        }),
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
            if dirty {
                cx.text("settings.agents.unsaved_changes")
            } else {
                cx.text("settings.agents.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-agents-save",
                cx.text("settings.agents.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .loading(wb.saving)
            .on_press(|s: &mut App, _| save_workbench(s))
            .build(cx),
        ],
    ))
}

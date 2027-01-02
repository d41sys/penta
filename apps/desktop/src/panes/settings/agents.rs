//! The Agents section: where the models run, how far a run may go, how wide the chat is, the
//! credential vault and the rules that keep the agent inside the engagement.

use agent::AgentWorkbenchSettings;
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El};

use super::{agent_page, change, workspace_page};
use crate::App;
use crate::host::now_ms;
use crate::panes::agent::limits::{HISTORY_RANGE, RunLimits, TOKENS_RANGE, TURNS_RANGE};
use crate::shell::appearance::ChatWidth;
use settings_ui::page::{self, Group, Named, Row, Stepper, footer, nudge, status_text};
use ui::{self, Kind, Size};

#[derive(Debug, Default)]
pub(super) struct AgentWorkbenchUiState {
    pub loaded: bool,
    pub settings: AgentWorkbenchSettings,
    pub saved: Option<AgentWorkbenchSettings>,
    pub saving: bool,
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
    load_workbench(app);
}

/// Reads when an agent's work is told of, once.
pub(super) fn load_workbench(app: &mut App) {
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
    let cfg = app.scope.agent_wb.settings.clone();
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

/// Saves the run limits `edit` makes of the ones on show, and shows them at once. Until the
/// saved ones are read there is nothing to change.
fn set_limits(app: &mut App, edit: impl FnOnce(&mut RunLimits)) {
    let Some(host) = app.host.clone() else { return };
    let Some(mut next) = app.scope.agent_page.limits else {
        return;
    };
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

/// The row of `l`; with the limits not `known`, its buttons are off.
fn limit_row(cx: &Cx, size: Size, known: bool, l: Limit<'_>) -> Row<App> {
    let (can_down, can_up, is_default) = if known { l.at } else { (false, false, true) };
    let (step, reset) = (l.step, l.reset);
    let control = Stepper {
        base: l.name.base,
        shown: if known { l.shown } else { "–".to_string() },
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
    let known = app.scope.agent_page.limits.is_some();
    let now = app.scope.agent_page.limits.unwrap_or_default();
    let d = RunLimits::default();
    vec![
        limit_row(
            cx,
            size,
            known,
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
            known,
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
            known,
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
            known,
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
            known,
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
    let n = &app.scope.agent_wb.settings.notifications;

    let chat = vec![page::choice(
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
    )];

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

    let mcp_rows = vec![Row::auto(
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
    )];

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

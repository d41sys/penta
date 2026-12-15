//! The Agents section: where the models run, how far a run may go, how wide the chat is, the
//! credential vault and the rules that keep the agent inside the engagement.

use weft::kit::Tone;
use weft::{Act, Cx};

use super::page::{self, Group, Named, Row, Stepper, nudge};
use super::{agent_page, change, workspace_page};
use crate::App;
use crate::host::now_ms;
use crate::panes::agent::limits::{HISTORY_RANGE, RunLimits, TOKENS_RANGE, TURNS_RANGE};
use crate::shell::appearance::ChatWidth;
use crate::ui::Size;

pub(super) fn load(app: &mut App) {
    if !app.scope.agent_page.loaded {
        agent_page::load_agent_page(app);
    }
    workspace_page::load(app);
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

fn limit_row(cx: &Cx, size: Size, l: Limit) -> Row {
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

fn limit_rows(app: &App, cx: &Cx, size: Size) -> Vec<Row> {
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

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group> {
    let chat = vec![page::choice(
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
        |s, act, v| change(s, act, |ap| ap.chat_width = v),
    )];
    vec![
        Group::new("Models", agent_page::model_rows(app, cx)),
        Group::new("Run limits", limit_rows(app, cx, size))
            .notes(["A change applies to the next request, not to one that is running."]),
        Group::new("Chat", chat),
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

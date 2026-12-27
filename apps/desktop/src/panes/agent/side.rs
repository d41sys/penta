//! `/btw <question>`: a side question in a panel beside the chat. It has a short thread of its
//! own (kept only while the app runs) and answers from a snapshot of the workspace with no
//! tools; nothing of it is added to the chat, and the chat's messages are not sent with it.

use agent::{LlmPool, ModelGate, SideQuestionExchange, answer_side_question_with_pool};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row};

use super::autonomous::{Resolved, resolve_provider};
use super::backend::provider_error_words;
use super::said::said;
use super::{chat, settings};
use crate::App;
use ui::{self, Kind, SplitState, Tokens};

/// The most turns the panel keeps; the oldest go first.
const MAX_TURNS: usize = 40;

const EXAMPLES: [(&str, &str); 3] = [
    (
        "agent.starter.side_unverified",
        "agent.starter.side_unverified_prompt",
    ),
    (
        "agent.starter.side_coverage",
        "agent.starter.side_coverage_prompt",
    ),
    (
        "agent.starter.side_login",
        "agent.starter.side_login_prompt",
    ),
];

#[derive(Debug, Clone)]
pub struct SideTurn {
    pub question: String,
    pub answer: String,
    /// What to do about a provider that did not answer.
    pub error: Option<String>,
    /// The answer is the workspace snapshot alone: no model took part.
    pub offline: bool,
}

pub struct SideState {
    pub open: bool,
    pub input: String,
    pub busy: bool,
    pub turns: Vec<SideTurn>,
    pub md: chat::MdCache,
    pub split: SplitState,
}

impl Default for SideState {
    fn default() -> Self {
        Self {
            open: false,
            input: String::new(),
            busy: false,
            turns: Vec::new(),
            md: chat::MdCache::default(),
            split: SplitState::new(0.62),
        }
    }
}

/// The question of a `/btw <question>` message; `None` for anything else, and for `/btw` alone.
pub fn question_of(raw: &str) -> Option<String> {
    let rest = raw.trim().strip_prefix("/btw")?;
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let question = rest.trim();
    (!question.is_empty()).then(|| question.to_string())
}

/// Opens the panel and asks `question` in it.
pub fn open_and_ask(app: &mut App, question: String) {
    app.agent.side.open = true;
    ask(app, question);
}

fn ask_typed(app: &mut App) {
    let question = std::mem::take(&mut app.agent.side.input);
    if !question.trim().is_empty() && !ask(app, question.clone()) {
        app.agent.side.input = question;
    }
}

/// Asks `question`; false when one is already being answered or nothing can be asked.
fn ask(app: &mut App, question: String) -> bool {
    let question = question.trim().to_string();
    if question.is_empty() {
        return false;
    }
    if app.agent.side.busy {
        app.toast(Tone::Neutral, app.text("agent.side.still_answering"));
        return false;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("agent.no_workspace"));
        return false;
    };
    let history: Vec<SideQuestionExchange> = app
        .agent
        .side
        .turns
        .iter()
        .filter(|t| !t.offline && t.error.is_none())
        .map(|t| SideQuestionExchange {
            question: t.question.clone(),
            answer: t.answer.clone(),
        })
        .collect();
    let backend = app.agent.autonomous.setup().backend.clone();
    app.agent.side.busy = true;
    let asked = question.clone();
    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let resolved = tokio::task::spawn_blocking({
                let host = std::sync::Arc::clone(&host);
                move || {
                    let r = resolve_provider(&host, backend.as_ref())?;
                    let Resolved { entry, name, kind } = r;
                    let base_url = entry.base_url.clone();
                    Ok::<_, String>((
                        settings::llm_pool_entries(&host, entry),
                        name,
                        kind,
                        base_url,
                    ))
                }
            })
            .await
            .map_err(|e| e.to_string())??;
            let (entries, name, kind, base_url) = resolved;
            let gate = ModelGate::for_workspace(&host.store, "side question", "");
            let pool = LlmPool::new(entries, host.llm_breakers.clone(), gate);
            let answer = answer_side_question_with_pool(
                &question,
                &history,
                &host.store,
                &scope,
                &pool,
                Some(&host.vault),
            )
            .await
            .response;
            Ok::<_, String>((answer, name, kind, base_url))
        },
        move |app, _, result| {
            let turn = match result {
                Ok((answer, name, kind, base_url)) => SideTurn {
                    question: asked,
                    offline: !answer.used_llm,
                    error: answer
                        .llm_error
                        .as_deref()
                        .map(|cause| provider_error_words(&name, kind, &base_url, cause)),
                    answer: answer.answer,
                },
                Err(err) => SideTurn {
                    question: asked,
                    answer: String::new(),
                    error: Some(err),
                    offline: true,
                },
            };
            let side = &mut app.agent.side;
            side.busy = false;
            side.turns.push(turn);
            if side.turns.len() > MAX_TURNS {
                side.turns.remove(0);
            }
        },
    );
    true
}

fn retry(app: &mut App) {
    let side = &mut app.agent.side;
    if side.busy {
        return;
    }
    if let Some(last) = side.turns.pop() {
        ask(app, last.question);
    }
}

fn clear(app: &mut App) {
    let side = &mut app.agent.side;
    side.turns.clear();
    side.input.clear();
}

fn fill(app: &mut App, words: String) {
    app.agent.side.input = words;
}

/// The panel: a part with the thread of side questions and a field to ask the next.
pub fn side_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let side = &app.agent.side;
    let body = if side.turns.is_empty() && !side.busy {
        let starters = EXAMPLES.map(|(label, prompt)| (app.text(label), app.text(prompt)));
        chat::empty_chat(
            cx,
            "agent-side-empty",
            width,
            &app.text("agent.side.title"),
            &app.text("agent.side.sentence"),
            &starters,
            fill,
        )
    } else {
        let mut turns = Vec::new();
        for (i, turn) in side.turns.iter().enumerate() {
            turns.push(chat::user_turn(
                cx,
                &format!("agent-side-q-{i}"),
                width,
                &turn.question,
                Vec::new(),
            ));
            if !turn.answer.is_empty() {
                if turn.offline {
                    turns.push(chat::notice(
                        cx,
                        &format!("agent-side-offline-{i}"),
                        cx.text("agent.side.offline"),
                    ));
                }
                turns.push(chat::assistant_turn(
                    cx,
                    &side.md,
                    &format!("agent-side-a-{i}"),
                    &turn.answer,
                ));
            }
            if let Some(err) = &turn.error {
                let retry_btn = (i + 1 == side.turns.len() && !side.busy).then(|| {
                    chat::retry_button(cx, "agent-side-retry", &app.text("agent.try_again"), retry)
                });
                turns.push(chat::error_turn(
                    cx,
                    &format!("agent-side-err-{i}"),
                    &said(cx, err),
                    retry_btn,
                ));
            }
        }
        if side.busy {
            turns.push(chat::status_line(
                cx,
                "agent-side-busy",
                &app.text("agent.side.answering"),
                true,
            ));
        }
        chat::transcript(cx, "agent-side-thread", width, turns)
    };
    side.md.sweep();
    let input = row()
        .key("agent-side-ask")
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .pad_xy(chat::side_pad(cx, width), tk.block)
        .child(
            ui::field(
                cx,
                "agent-side-input",
                cx.text("agent.side.question"),
                side.input.clone(),
            )
            .placeholder(cx.text("agent.side.placeholder"))
            .on_change(|app: &mut App, _, v| app.agent.side.input = v)
            .on_submit(|app: &mut App, _| ask_typed(app))
            .build(cx)
            .grow(1.0)
            .min_w(0.0),
        )
        .child(
            ui::button(
                cx,
                "agent-side-send",
                cx.text("agent.side.ask"),
                Kind::Primary,
            )
            .icon(Builtin::ArrowUp)
            .disabled(side.input.trim().is_empty() || side.busy)
            .on_press(|app: &mut App, _| ask_typed(app))
            .build(cx),
        );
    ui::part("agent-side")
        .title(cx.text("agent.side.question"))
        .actions([
            ui::icon_button(
                cx,
                "agent-side-clear",
                cx.text("agent.side.clear"),
                Builtin::Trash,
            )
            .disabled(side.turns.is_empty())
            .on_press(|app: &mut App, _| clear(app))
            .build(cx),
            ui::icon_button(
                cx,
                "agent-side-close",
                cx.text("agent.side.close"),
                Builtin::Close,
            )
            .on_press(|app: &mut App, _| app.agent.side.open = false)
            .build(cx),
        ])
        .body([col().w_full().grow(1.0).h(0.0).child(body).child(input)])
        .build(t)
}

#[cfg(test)]
mod tests {
    use super::question_of;

    #[test]
    fn btw_takes_the_words_after_it_and_nothing_else_does() {
        assert_eq!(
            question_of("/btw what is CWE-639?").as_deref(),
            Some("what is CWE-639?")
        );
        assert_eq!(question_of("  /btw\twhy  ").as_deref(), Some("why"));
        assert_eq!(question_of("/btw"), None);
        assert_eq!(question_of("/btwx hello"), None);
        assert_eq!(question_of("tell me /btw"), None);
    }
}

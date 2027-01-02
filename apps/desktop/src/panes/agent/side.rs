//! `/btw <question>`: a side question in a panel beside the chat. It has a short thread of its
//! own (kept only while the app runs) and answers from a snapshot of the workspace with no
//! tools; nothing of it is added to the chat, and the chat's messages are not sent with it.

use agent::{
    ContextDocument, LlmPool, ModelGate, ModelRole, SideQuestionExchange,
    answer_side_question_with_pool,
};
use std::rc::Rc;

use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row};

use super::autonomous::{FALLBACK_MODEL, Resolved, resolve_for, slash};
use super::backend::{Endpoint, ProviderView, provider_error_words};
use super::model::{Backend, ChatId};
use super::said::said;
use super::{chat, composer, settings};
use crate::App;
use ui::{self, Kind, SplitState, Tokens, space};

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
    /// What went with the question: its History id and label.
    pub attached: Option<(Option<i64>, String)>,
}

/// A recorded request handed to the side panel: what its chip says and what the model gets.
#[derive(Debug, Clone)]
pub struct Attachment {
    pub label: String,
    pub document: ContextDocument,
}

/// The attachment of the questions typed in the panel: of the chat and model it was made for.
#[derive(Debug, Clone)]
pub struct Attached {
    pub attachment: Attachment,
    chat: Option<ChatId>,
    backend: Option<Backend>,
    /// The endpoint and model that got it, once one has.
    model: Option<Endpoint>,
}

pub struct SideState {
    pub open: bool,
    pub input: String,
    pub busy: bool,
    pub turns: Vec<SideTurn>,
    /// Goes with each question typed here, until it is taken off.
    pub attached: Option<Attached>,
    /// Why the attachment was last taken off without being asked to, as a string key.
    pub dropped: Option<&'static str>,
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
            attached: None,
            dropped: None,
            md: chat::MdCache::default(),
            split: SplitState::new(0.62),
        }
    }
}

/// The question of a `/btw <question>` message; `None` for anything else, and for `/btw` alone.
pub fn question_of(raw: &str) -> Option<String> {
    let question = slash(raw, "/btw")?;
    (!question.is_empty()).then(|| question.to_string())
}

/// Opens the panel and asks `question` in it. It is a new question, so what an earlier one
/// had attached is left behind; `attachment` goes with this one and the ones typed after it.
///
/// Where another model than the chat's answers (see [`outside_model`]), a question with an
/// attachment is only typed, for the person to send. Returns whether it was.
pub fn open_and_ask(app: &mut App, question: String, attachment: Option<Attachment>) -> bool {
    app.agent.side.open = true;
    if app.agent.side.busy {
        app.toast(Tone::Neutral, app.text("agent.side.still_answering"));
        return false;
    }
    app.agent.side.dropped = (attachment.is_none() && app.agent.side.attached.is_some())
        .then_some("agent.side.dropped_new");
    app.agent.side.attached = attachment.map(|attachment| Attached {
        attachment,
        chat: app.agent.autonomous.selected_id,
        backend: app.agent.autonomous.setup().backend.clone(),
        model: None,
    });
    if outside_model(app).is_some() {
        type_in(app, &question);
        return true;
    }
    ask(app, question, false);
    false
}

/// Puts `question` in the field, after what is already typed there.
fn type_in(app: &mut App, question: &str) {
    let input = &mut app.agent.side.input;
    if input.trim().is_empty() {
        input.clear();
    } else if input.ends_with(question) {
        return;
    } else {
        input.push(' ');
    }
    input.push_str(question);
}

/// The model that gets the attachment, when it is not the chat's own: the model of the small
/// jobs, or else, beside an external agent's chat, the default linked one, as [`resolve_for`]
/// picks it, and the fallbacks when it fails.
///
/// While the models are not read yet it is not known which one answers, so none counts as the
/// chat's own.
pub(super) fn outside_model(app: &App) -> Option<String> {
    let attached = app.agent.side.attached.as_ref()?;
    let linked = &app.agent.linked;
    if let Some(why) = model_unknown(app) {
        return Some(app.text(why));
    }
    let named = |p: &ProviderView| format!("{} ({})", p.model, p.name);
    let small = linked.role_provider(ModelRole::Small);
    let backend = attached.backend.as_ref();
    if !backend.is_some_and(Backend::is_acp) {
        let own = linked.provider_for(backend).map(|p| &p.id);
        small.filter(|p| Some(&p.id) != own)?;
    }
    let Some(first) = small.or_else(|| linked.provider_for(None)) else {
        return Some(format!("{FALLBACK_MODEL} (Ollama)"));
    };
    let others = linked.providers.iter();
    let others = others.filter(|p| p.fallback && p.id != first.id).map(named);
    let others = others.collect::<Vec<_>>().join(", ");
    Some(if others.is_empty() {
        named(first)
    } else {
        app.format(
            "agent.side.outside_or",
            &[("model", &named(first)), ("others", &others)],
        )
    })
}

/// Takes the attachment off when the chat or the model it was made for is not the one now.
pub fn follow_chat(app: &mut App) {
    let chat = app.agent.autonomous.selected_id;
    let backend = app.agent.autonomous.setup().backend.clone();
    let side = &mut app.agent.side;
    if side
        .attached
        .as_ref()
        .is_some_and(|a| a.chat != chat || a.backend != backend)
    {
        side.attached = None;
        side.dropped = Some("agent.side.dropped");
    }
}

/// Why a question with an attachment cannot be sent yet: which model answers is not known.
fn model_unknown(app: &App) -> Option<&'static str> {
    let linked = &app.agent.linked;
    if linked.failed {
        Some("agent.side.unread")
    } else {
        (!linked.loaded).then_some("agent.side.loading")
    }
}

/// The models a question beside a chat on `backend` can reach as the window knows them: the one
/// that answers, then the fallbacks. `None` while that is not known.
fn named_models(app: &App, backend: Option<&Backend>) -> Option<Vec<Endpoint>> {
    let linked = &app.agent.linked;
    let own = backend.filter(|b| !b.is_acp());
    let first = linked
        .role_provider(ModelRole::Small)
        .or_else(|| linked.provider_for(own));
    let first = linked.endpoint(first)?;
    let others = linked.providers.iter().filter(|p| p.fallback);
    let others = others.filter_map(|p| linked.endpoint(Some(p)));
    let others: Vec<Endpoint> = others.filter(|other| *other != first).collect();
    Some(std::iter::once(first).chain(others).collect())
}

fn ask_typed(app: &mut App) {
    if app.agent.side.attached.is_some()
        && let Some(why) = model_unknown(app)
    {
        app.toast(Tone::Neutral, app.text(why));
        return;
    }
    let question = std::mem::take(&mut app.agent.side.input);
    if !question.trim().is_empty() && !ask(app, question.clone(), false) {
        app.agent.side.input = question;
    }
}

/// Asks `question`; false when one is already being answered or nothing can be asked. A retry
/// is not sent at all when its attachment turns out to have gone.
fn ask(app: &mut App, question: String, retry: bool) -> bool {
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
    follow_chat(app);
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
    let named = named_models(app, backend.as_ref());
    let attached = app.agent.side.attached.clone();
    app.agent.side.busy = true;
    let asked = question.clone();
    let label = attached
        .as_ref()
        .map(|a| (a.attachment.document.history_id, a.attachment.label.clone()));
    let kept = label.clone();
    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let resolved = tokio::task::spawn_blocking({
                let host = std::sync::Arc::clone(&host);
                move || {
                    let r = resolve_for(&host, Some(ModelRole::Small), backend.as_ref())?;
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
            let models = entries.iter();
            let models: Vec<Endpoint> = models
                .map(|e| (e.base_url.clone(), e.model.clone()))
                .collect();
            // Another Penta may have changed the settings since this one read them: a request
            // goes to no model the person was not told of.
            if attached.is_some() && named.as_ref() != Some(&models) {
                return Ok(None);
            }
            let model = models.into_iter().next().unwrap_or_default();
            // The provider's model can be changed in Settings while the panel stands.
            let moved = attached
                .as_ref()
                .is_some_and(|a| a.model.as_ref().is_some_and(|had| *had != model));
            if moved && retry {
                return Ok(Some((None, name, kind, base_url, (model, moved))));
            }
            let documents: Vec<ContextDocument> = attached
                .filter(|_| !moved)
                .map(|a| a.attachment.document)
                .into_iter()
                .collect();
            let gate = ModelGate::for_workspace(&host.store, "side question", "");
            let pool = LlmPool::new(entries, host.llm_breakers.clone(), gate);
            let answer = answer_side_question_with_pool(
                &question,
                &history,
                &documents,
                &host.store,
                &scope,
                &pool,
                Some(&host.vault),
            )
            .await
            .response;
            Ok::<_, String>(Some((Some(answer), name, kind, base_url, (model, moved))))
        },
        move |app, _, result| {
            let turn = match result {
                Ok(None) => {
                    app.agent.side.busy = false;
                    type_in(app, &asked);
                    app.toast(Tone::Warning, app.text("agent.side.changed"));
                    super::load_agent_settings(app);
                    return;
                }
                Ok(Some((answer, name, kind, base_url, (model, moved)))) => {
                    let gone = app.text("agent.side.retry_gone");
                    let side = &mut app.agent.side;
                    if moved {
                        side.attached = None;
                        side.dropped = Some("agent.side.dropped");
                    } else if let Some(attached) = &mut side.attached {
                        attached.model = Some(model);
                    }
                    let Some(answer) = answer else {
                        side.busy = false;
                        side.turns.push(SideTurn {
                            question: asked,
                            answer: String::new(),
                            error: Some(gone),
                            offline: true,
                            attached: kept,
                        });
                        return;
                    };
                    SideTurn {
                        question: asked,
                        attached: label.filter(|_| !moved),
                        offline: !answer.used_llm,
                        error: answer
                            .llm_error
                            .as_deref()
                            .map(|cause| provider_error_words(&name, kind, &base_url, cause)),
                        answer: answer.answer,
                    }
                }
                Err(err) => SideTurn {
                    question: asked,
                    answer: String::new(),
                    error: Some(err),
                    offline: true,
                    attached: kept,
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

/// Asks the failed question again with what went with it, and not at all without that.
fn retry(app: &mut App) {
    if app.agent.side.busy {
        return;
    }
    follow_chat(app);
    let gone = app.text("agent.side.retry_gone");
    let side = &mut app.agent.side;
    let Some(last) = side.turns.last_mut() else {
        return;
    };
    let held = side.attached.as_ref().map(|a| {
        (
            a.attachment.document.history_id,
            a.attachment.label.as_str(),
        )
    });
    if let Some((id, label)) = &last.attached
        && held != Some((*id, label.as_str()))
    {
        last.error = Some(gone);
        return;
    }
    if let Some(last) = side.turns.pop() {
        ask(app, last.question, true);
    }
}

fn clear(app: &mut App) {
    let side = &mut app.agent.side;
    side.turns.clear();
    side.input.clear();
    side.attached = None;
    side.dropped = None;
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
            // They ask about the workspace, and would replace what was typed for the request.
            if side.attached.is_some() {
                &[]
            } else {
                &starters
            },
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
                turn.attached
                    .iter()
                    .map(|(_, label)| label.clone())
                    .collect(),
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
    let pad = chat::side_pad(cx, width);
    let note = |key: &str, words: &str| {
        ui::text::caption(t, words.to_string())
            .key(key)
            .w_full()
            .wrap(true)
            .max_lines(4)
    };
    let outside = outside_model(app);
    let attached = side.attached.as_ref().map(|a| {
        let goes = match (model_unknown(app), &outside) {
            (Some(why), _) => cx.text(why).to_string(),
            (None, Some(model)) => {
                let key = if a.backend.as_ref().is_some_and(Backend::is_acp) {
                    "agent.side.outside"
                } else {
                    "agent.side.small"
                };
                cx.format(key, &[("model", model)])
            }
            (None, None) => cx.text("agent.side.attached").to_string(),
        };
        col()
            .key("agent-side-attached")
            .w_full()
            .shrink(0.0)
            .gap(space::XS)
            .pad_xy(pad, 0.0)
            .child(row().child(composer::chip(
                cx,
                "agent-side-chip".into(),
                Builtin::Globe,
                &a.attachment.label,
                Rc::new(|app: &mut App| app.agent.side.attached = None),
            )))
            .child(note("agent-side-attached-note", &goes))
    });
    let dropped = side.dropped.map(|why| {
        row()
            .key("agent-side-dropped")
            .w_full()
            .shrink(0.0)
            .pad_xy(pad, 0.0)
            .child(note("agent-side-dropped-note", cx.text(why)))
    });
    let input = row()
        .key("agent-side-ask")
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .align(Align::End)
        .pad_xy(pad, tk.block)
        .child(
            // It grows with the question, so the one Explain types can be read whole.
            ui::text_area(
                "agent-side-input",
                cx.text("agent.side.question"),
                side.input.clone(),
            )
            .placeholder(cx.text("agent.side.placeholder"))
            .up_to_lines(composer::MAX_ROWS)
            .on_change(|app: &mut App, _, v| app.agent.side.input = v)
            .on_submit(|app: &mut App, _| ask_typed(app))
            .build(cx)
            .submit_on_enter(true)
            .w(0.0)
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
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(body)
            .children(attached)
            .children(dropped)
            .child(input)])
        .build(t)
}

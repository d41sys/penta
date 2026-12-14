//! Read-only Side Question (`/btw`) mode: context-isolated Q&A over a nonce-framed snapshot
//! of the current workspace via `penta_agent::answer_side_question`, with zero tool execution.

use penta_agent::{ModelProfile, SideQuestionExchange, SideQuestionResponse, answer_side_question};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row};

use super::{chat, settings};
use crate::App;
use crate::ui::{self, space, text};

#[derive(Debug, Clone)]
pub struct SideEntry {
    pub id: u64,
    pub question: String,
    pub response: SideQuestionResponse,
}

#[derive(Default)]
pub struct BtwState {
    pub input: String,
    pub busy: bool,
    pub entries: Vec<SideEntry>,
    pub next_id: u64,
    pub error: Option<String>,
    pub md: chat::MdCache,
}

pub fn ask(app: &mut App) {
    let question = app.agent.btw.input.clone();
    if ask_text(app, question) {
        app.agent.btw.input.clear();
    }
}

/// Asks `question`, whatever the composer holds. False when nothing was asked.
fn ask_text(app: &mut App, question: String) -> bool {
    let question = question.trim().to_string();
    if question.is_empty() || app.agent.btw.busy {
        return false;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return false;
    };

    let history: Vec<SideQuestionExchange> = app
        .agent
        .btw
        .entries
        .iter()
        .filter(|e| e.response.used_llm)
        .map(|e| SideQuestionExchange {
            question: e.question.clone(),
            answer: e.response.answer.clone(),
        })
        .collect();

    app.agent.btw.busy = true;
    app.agent.btw.error = None;

    let q_for_ui = question.clone();
    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let llm_cfg = tokio::task::spawn_blocking({
                let host = std::sync::Arc::clone(&host);
                move || settings::default_llm_config(&host).ok().flatten()
            })
            .await
            .ok()
            .flatten();

            let (profile, api_key) = match llm_cfg {
                Some(cfg) if !cfg.base_url.trim().is_empty() && !cfg.model.trim().is_empty() => (
                    Some(ModelProfile {
                        id: "side-question".to_string(),
                        provider: cfg.provider.into(),
                        base_url: cfg.base_url,
                        model: cfg.model,
                    }),
                    (!cfg.api_key.trim().is_empty()).then_some(cfg.api_key),
                ),
                _ => (None, None),
            };

            answer_side_question(&question, &history, &host.store, &scope, profile, api_key).await
        },
        move |app, _, response| {
            app.agent.btw.busy = false;
            app.agent.btw.next_id += 1;
            let id = app.agent.btw.next_id;
            app.agent.btw.entries.push(SideEntry {
                id,
                question: q_for_ui,
                response,
            });
        },
    );
    true
}

/// Example questions the empty chat offers.
const EXAMPLE_QUESTIONS: [&str; 3] = [
    "Which findings are still unverified, and what would verify each?",
    "Which in-scope hosts have no coverage recorded yet?",
    "What does CWE-639 mean for the invoice endpoints History has seen?",
];

fn fill_question(app: &mut App, words: String) {
    app.agent.btw.input = words;
}

/// Asks the last question again, after an error; the composer is left as it is.
fn retry(app: &mut App) {
    if let Some(last) = app.agent.btw.entries.last() {
        let question = last.question.clone();
        ask_text(app, question);
    }
}

/// The header actions: a new chat (clears the questions).
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let b = &app.agent.btw;
    vec![
        ui::chrome_button("agent-btw-clear", "New chat", Builtin::SquarePen)
            .disabled(b.entries.is_empty() || b.busy)
            .on_press(|app: &mut App, _| {
                app.agent.btw.entries.clear();
                app.agent.btw.error = None;
            })
            .build(cx)
            .tooltip("New chat"),
    ]
}

pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let b = &app.agent.btw;
    let body = if b.entries.is_empty() && !b.busy && b.error.is_none() {
        chat::empty_chat(
            cx,
            "agent-btw-empty",
            width,
            "Ask about this workspace. Nothing runs and the agent's chat is left alone.",
            &EXAMPLE_QUESTIONS,
            fill_question,
        )
    } else {
        let mut turns = Vec::new();
        for entry in &b.entries {
            turns.push(chat::user_turn(
                cx,
                &format!("agent-btw-q-{}", entry.id),
                width,
                &entry.question,
                Vec::new(),
            ));
            turns.push(chat::assistant_turn(
                cx,
                &b.md,
                &format!("agent-btw-entry-{}", entry.id),
                &entry.response.answer,
            ));
            let source = if entry.response.used_llm {
                "Answered by the model"
            } else {
                "Answered from the offline snapshot"
            };
            let meta = format!(
                "{source} over {} findings, {} requests and {} coverage records",
                entry.response.findings_count,
                entry.response.traffic_count,
                entry.response.coverage_count
            );
            turns.push(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(chat::copy_reply(
                        cx,
                        &format!("agent-btw-copy-{}", entry.id),
                        &entry.response.answer,
                    ))
                    .child(
                        text::caption(cx.theme(), meta.clone())
                            .max_lines(1)
                            .tooltip(meta)
                            .min_w(0.0)
                            .shrink(1.0),
                    ),
            );
        }
        if let Some(err) = &b.error {
            turns.push(chat::error_turn(
                cx,
                "agent-btw-err",
                err,
                (!b.busy).then(|| chat::retry_button(cx, "agent-btw-retry", retry)),
            ));
        }
        if b.busy {
            turns.push(chat::status_line(
                cx,
                "agent-btw-busy",
                "Reading the workspace snapshot…",
            ));
        }
        chat::transcript(cx, "agent-btw-feed", width, turns)
    };

    let composer = chat::composer(
        cx,
        width,
        chat::Composer {
            key: "agent-btw-input",
            label: "Side question",
            value: b.input.clone(),
            placeholder: "Ask about findings, scope, coverage or a CWE",
            on_change: |app, v| app.agent.btw.input = v,
            on_send: ask,
            controls: vec![text::caption(cx.theme(), "Read only, no tools")],
            action: chat::send_button(
                cx,
                "agent-btw-send",
                !b.busy && !b.input.trim().is_empty(),
                ask,
            ),
            chips: None,
        },
    );
    let out = col()
        .key("agent-btw-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body)
        .child(composer);
    b.md.sweep();
    out
}

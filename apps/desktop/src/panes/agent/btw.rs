//! Read-only Side Question (`/btw`) mode: context-isolated Q&A over a nonce-framed snapshot
//! of the current workspace via `penta_agent::answer_side_question`, with zero tool execution.

use penta_agent::{ModelProfile, SideQuestionExchange, SideQuestionResponse, answer_side_question};
use weft::kit::{Banner, Tone};
use weft::{Align, Builtin, Cx, El, col, el, row};

use super::settings;
use crate::App;
use crate::ui::{self, Kind, Tokens, color, space, text};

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
}

pub fn ask(app: &mut App) {
    let question = app.agent.btw.input.trim().to_string();
    if question.is_empty() || app.agent.btw.busy {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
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

    app.agent.btw.input.clear();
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
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let b = &app.agent.btw;

    let header = ui::section_header(
        cx,
        "agent-btw-head",
        "Side Question (/btw)",
        [
            ui::tag(cx, "read-only · zero tools", Tone::Neutral),
            ui::button(cx, "agent-btw-clear", "Clear", Kind::Ghost)
                .disabled(b.entries.is_empty() || b.busy)
                .on_press(|app: &mut App, _| {
                    app.agent.btw.entries.clear();
                    app.agent.btw.error = None;
                })
                .build(cx),
        ],
    );

    let body = if b.entries.is_empty() && !b.busy {
        ui::empty_state(
            cx,
            "agent-btw-empty",
            "Context-isolated Q&A",
            Some(
                "Ask about captured findings, traffic, coverage gaps, or OWASP/CWE guidance without mutating the active agent transcript or executing tools.",
            ),
            None,
        )
    } else {
        let mut feed = col()
            .key("agent-btw-feed")
            .w_full()
            .pad_xy(tk.inset, tk.block)
            .gap(tk.block);

        for entry in &b.entries {
            let meta = format!(
                "{} findings · {} traffic · {} coverage",
                entry.response.findings_count,
                entry.response.traffic_count,
                entry.response.coverage_count
            );
            let mode_tag = if entry.response.used_llm {
                ui::tag(cx, "LLM", Tone::Success)
            } else {
                ui::tag(cx, "Offline snapshot", Tone::Neutral)
            };
            let copy_answer = entry.response.answer.clone();
            let card = col()
                .key(format!("agent-btw-entry-{}", entry.id))
                .w_full()
                .shrink(0.0)
                .gap(space::SM)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(
                            text::body_strong(t, entry.question.clone())
                                .tooltip(entry.question.clone())
                                .min_w(0.0)
                                .grow(1.0),
                        )
                        .child(mode_tag)
                        .child(
                            ui::icon_button(
                                cx,
                                &format!("agent-btw-copy-{}", entry.id),
                                "Copy answer",
                                Builtin::Copy,
                            )
                            .on_press(move |app: &mut App, act| {
                                act.copy(copy_answer.clone());
                                app.toast(Tone::Success, "Copied /btw answer.");
                            })
                            .build(cx),
                        ),
                )
                .child(
                    col()
                        .w_full()
                        .pad_xy(space::MD, space::SM)
                        .radius(tk.radius.control)
                        .fill(color::well(t))
                        .gap(space::XS)
                        .child(text::body(t, entry.response.answer.clone()))
                        .child(text::caption(t, meta.clone()).tooltip(meta).min_w(0.0)),
                )
                .child(ui::divider(t));
            feed = feed.child(card);
        }

        if b.busy {
            feed = feed.child(
                Banner::new(
                    "agent-btw-busy",
                    Tone::Accent,
                    "Analyzing read-only workspace snapshot…",
                )
                .build(cx),
            );
        }

        col()
            .key("agent-btw-scroll")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .scroll_y()
            .child(feed)
    };

    let composer = row()
        .key("agent-btw-composer")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(cx, "agent-btw-input", "Side question", b.input.clone())
                .placeholder("Ask /btw about findings, scope, or CWE…")
                .on_change(|app: &mut App, _, v| app.agent.btw.input = v)
                .on_submit(|app: &mut App, _| ask(app))
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            ui::button(cx, "agent-btw-send", "Ask /btw", Kind::Primary)
                .disabled(b.busy || b.input.trim().is_empty())
                .on_press(|app: &mut App, _| ask(app))
                .build(cx),
        );

    let mut root = col()
        .key("agent-btw-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(header);
    if let Some(err) = &b.error {
        root = root.child(
            el().w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(Banner::new("agent-btw-err", Tone::Danger, err.as_str()).build(cx)),
        );
    }
    root.child(body).child(ui::divider(t)).child(composer)
}

//! Mentor Lens sub-pane: live OWASP ASVS / PTES educational cards generated from workspace bus
//! events via `host.mentor` (`MentorLens::explain_event`).

use penta_agent::{MentorCard, MentorLens};
use penta_core::WorkspaceEvent;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, el, row};

use crate::App;
use crate::ui::{self, Kind, Tokens, color, space, text};

#[derive(Default)]
pub struct MentorState {
    pub cards: Vec<MentorCard>,
    pub loaded: bool,
}

/// Insert or refresh a Mentor card by `concept_key`, placing the most recently observed concept
/// at the top of the feed.
pub fn upsert_mentor_card(cards: &mut Vec<MentorCard>, card: MentorCard) {
    cards.retain(|c| c.concept_key != card.concept_key);
    cards.insert(0, card);
}

/// Explain a slice of workspace events through `mentor`, returning deduplicated cards newest-first.
pub fn collect_mentor_cards(mentor: &mut MentorLens, events: &[WorkspaceEvent]) -> Vec<MentorCard> {
    let mut cards = Vec::new();
    for ev in events {
        if let Some(card) = mentor.explain_event(ev) {
            upsert_mentor_card(&mut cards, card);
        }
    }
    cards
}

/// Populate Mentor cards from the workspace bus snapshot.
pub fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        async move {
            let events = host.bus().snapshot();
            let mut mentor = host.mentor.lock().await;
            collect_mentor_cards(&mut mentor, &events)
        },
        |app, _, cards| {
            app.agent.mentor.loaded = true;
            for card in cards.into_iter().rev() {
                upsert_mentor_card(&mut app.agent.mentor.cards, card);
            }
        },
    );
}

/// Explain a newly arrived workspace event live via `host.mentor`.
pub fn on_event(app: &mut App, ev: &WorkspaceEvent) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let ev = ev.clone();
    app.spawn(
        async move {
            let mut mentor = host.mentor.lock().await;
            mentor.explain_event(&ev)
        },
        |app, _, maybe_card| {
            if let Some(card) = maybe_card {
                upsert_mentor_card(&mut app.agent.mentor.cards, card);
            }
        },
    );
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let m = &app.agent.mentor;

    let count_label = format!(
        "{} card{}",
        m.cards.len(),
        if m.cards.len() == 1 { "" } else { "s" }
    );
    let header = ui::section_header(
        cx,
        "agent-mentor-head",
        "Mentor Lens",
        [
            text::caption(t, count_label.clone())
                .tooltip(count_label)
                .min_w(0.0),
            ui::button(cx, "agent-mentor-refresh", "Refresh", Kind::Ghost)
                .icon(Builtin::Refresh)
                .on_press(|app: &mut App, _| refresh(app))
                .build(cx),
            ui::button(cx, "agent-mentor-clear", "Clear", Kind::Ghost)
                .disabled(m.cards.is_empty())
                .on_press(|app: &mut App, _| app.agent.mentor.cards.clear())
                .build(cx),
        ],
    );

    if m.cards.is_empty() {
        return col()
            .key("agent-mentor-root")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(header)
            .child(ui::empty_state(
                cx,
                "agent-mentor-empty",
                "No mentor context yet",
                Some(
                    "Capture HTTP traffic, verify findings, or run an assessment to see OWASP ASVS explanations and live terminal checks here.",
                ),
                Some(
                    ui::button(cx, "agent-mentor-scan-bus", "Scan workspace events", Kind::Quiet)
                        .on_press(|app: &mut App, _| refresh(app))
                        .build(cx),
                ),
            ));
    }

    let mut feed = col()
        .key("agent-mentor-feed")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    for (idx, card) in m.cards.iter().enumerate() {
        feed = feed.child(mentor_card_view(cx, idx, card));
    }

    col()
        .key("agent-mentor-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(header)
        .child(
            col()
                .key("agent-mentor-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(feed),
        )
}

fn mentor_card_view(cx: &Cx, idx: usize, card: &MentorCard) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    let mut body = col()
        .key(format!("agent-mentor-card-{idx}"))
        .w_full()
        .shrink(0.0)
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    text::body_strong(t, card.title.clone())
                        .tooltip(card.title.clone())
                        .min_w(0.0)
                        .shrink(1.0),
                )
                .child(el().grow(1.0))
                .child(ui::tag(cx, card.asvs_ref.clone(), Tone::Accent)),
        )
        .child(text::body(t, format!("What: {}", card.what)))
        .child(text::body(t, format!("Why now: {}", card.why_now)).color(t.colors.text_muted));

    if let Some(cmd) = &card.try_in_terminal {
        let cmd_copy = cmd.clone();
        body = body.child(
            row()
                .w_full()
                .pad_xy(space::MD, space::SM)
                .gap(tk.gap)
                .align(Align::Center)
                .radius(tk.radius.control)
                .fill(color::well(t))
                .child(
                    text::data(t, cmd.clone())
                        .tooltip(cmd.clone())
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("agent-mentor-copy-{idx}"),
                        "Copy command",
                        Kind::Quiet,
                    )
                    .icon(Builtin::Copy)
                    .on_press(move |app: &mut App, act| {
                        act.copy(cmd_copy.clone());
                        app.toast(Tone::Success, "Copied terminal command.");
                    })
                    .build(cx),
                ),
        );
    }

    body.child(ui::divider(t))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use penta_core::{Actor, EventBus, EventKind};
    use serde_json::json;

    use super::*;

    #[test]
    fn mentor_lens_generates_and_deduplicates_cards_newest_first() {
        let bus = EventBus::new();
        bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /api/invoices/101 -> 200",
            json!({ "path": "/api/invoices/101", "url": "http://127.0.0.1:3000/api/invoices/101" }),
        );
        bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /api/auth/token -> 200",
            json!({ "path": "/api/auth/token", "url": "http://127.0.0.1:3000/api/auth/token" }),
        );
        bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /api/invoices/102 -> 200",
            json!({ "path": "/api/invoices/102", "url": "http://127.0.0.1:3000/api/invoices/102" }),
        );

        let mut mentor = MentorLens::new();
        let cards = collect_mentor_cards(&mut mentor, &bus.snapshot());
        assert_eq!(cards.len(), 2);
        // Latest observed concept (`idor` on invoice 102) moves to the front with refreshed `why_now`.
        assert_eq!(cards[0].concept_key, "idor");
        assert!(cards[0].why_now.contains("/api/invoices/102"));
        assert!(cards[0].try_in_terminal.is_some());
        assert_eq!(cards[1].concept_key, "jwt");
    }
}

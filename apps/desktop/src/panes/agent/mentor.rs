//! Mentor Lens sub-pane: live OWASP ASVS / PTES educational cards generated from workspace bus
//! events via `host.mentor` (`MentorLens::explain_event`).

use penta_agent::{MentorCard, MentorLens};
use penta_core::WorkspaceEvent;
use weft::{Builtin, Cx, El, col};

use super::chat;
use crate::App;
use crate::ui::{self, Kind, space, text};

#[derive(Default)]
pub struct MentorState {
    pub cards: Vec<MentorCard>,
    pub loaded: bool,
    pub md: chat::MdCache,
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

/// The header actions: scan the workspace events again, and clear the cards.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    vec![
        ui::chrome_button("agent-mentor-refresh", "Refresh", Builtin::Refresh)
            .on_press(|app: &mut App, _| refresh(app))
            .build(cx)
            .tooltip("Scan workspace events again"),
        ui::chrome_button("agent-mentor-clear", "Clear", Builtin::SquarePen)
            .disabled(app.agent.mentor.cards.is_empty())
            .on_press(|app: &mut App, _| app.agent.mentor.cards.clear())
            .build(cx)
            .tooltip("Clear the cards"),
    ]
}

/// A card as the Markdown the column draws: what it is, why it matters now, and a command
/// to try in a code well with Copy.
fn card_markdown(card: &MentorCard) -> String {
    let mut md = format!(
        "**{}**\n\n{}\n\n*Why now:* {}",
        card.title, card.what, card.why_now
    );
    if let Some(cmd) = &card.try_in_terminal {
        md.push_str(&format!("\n\n```sh\n{cmd}\n```"));
    }
    md
}

pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let m = &app.agent.mentor;
    let body = if !m.loaded && m.cards.is_empty() {
        ui::empty_state(
            cx,
            "agent-mentor-loading",
            "Reading workspace events…",
            None,
            None,
        )
    } else if m.cards.is_empty() {
        ui::empty_state(
            cx,
            "agent-mentor-empty",
            "Nothing to explain yet",
            Some(
                "Capture traffic, verify a finding or run an assessment, and the OWASP ASVS reasons behind it show here.",
            ),
            Some(
                ui::button(
                    cx,
                    "agent-mentor-scan-bus",
                    "Scan workspace events",
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| refresh(app))
                .build(cx),
            ),
        )
    } else {
        // Oldest first, so the newest card sits at the foot like a new message.
        let turns = m
            .cards
            .iter()
            .enumerate()
            .rev()
            .map(|(idx, card)| {
                col()
                    .key(format!("agent-mentor-card-{idx}"))
                    .w_full()
                    .gap(space::XS)
                    .child(text::caption(t, card.asvs_ref.clone()))
                    .child(chat::assistant_turn(
                        cx,
                        &m.md,
                        &format!("agent-mentor-{}", card.concept_key),
                        &card_markdown(card),
                    ))
            })
            .collect();
        chat::transcript(cx, "agent-mentor-feed", width, turns)
    };
    let out = col()
        .key("agent-mentor-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body);
    m.md.sweep();
    out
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

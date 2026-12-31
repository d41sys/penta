//! The lessons Mentor mode draws on: live OWASP ASVS / PTES cards generated from workspace bus
//! events via `host.mentor` (`MentorLens::explain_event`). Mentor mode reads them with the
//! question, and its empty chat offers a question per card.

use agent::{ContextDocument, MentorCard, MentorLens};
use domain::WorkspaceEvent;

use crate::App;

/// The most cards Mentor reads at once.
const MAX_CARDS: usize = 8;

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
            recount(app);
        },
    );
}

/// Mentor's cards go to the model in Mentor mode, so the context meter counts them again.
fn recount(app: &mut App) {
    if app.agent.autonomous.setup().mode == super::model::ChatMode::Mentor {
        super::meter::refresh(app);
    }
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
                recount(app);
            }
        },
    );
}

/// A card as the Markdown the model reads: what it is, why it matters now, and a command to
/// try.
fn card_markdown(card: &MentorCard) -> String {
    let mut md = format!(
        "{} ({})\n{}\nWhy now: {}",
        card.title, card.asvs_ref, card.what, card.why_now
    );
    if let Some(cmd) = &card.try_in_terminal {
        md.push_str(&format!("\nTry: {cmd}"));
    }
    md
}

/// The cards Mentor mode reads with the question: what the workspace just showed that is worth
/// explaining (newest first, as many as fit).
pub fn context_documents(cards: &[MentorCard]) -> Vec<ContextDocument> {
    if cards.is_empty() {
        return Vec::new();
    }
    let text = cards
        .iter()
        .take(MAX_CARDS)
        .map(card_markdown)
        .collect::<Vec<_>>()
        .join("\n\n");
    vec![ContextDocument {
        history_id: None,
        name: "Mentor cards: what the workspace showed lately".to_string(),
        text,
    }]
}

/// Questions Mentor's empty chat offers: one per card the workspace produced, else general ones.
pub fn example_prompts(cards: &[MentorCard]) -> Vec<String> {
    let from_cards: Vec<String> = cards
        .iter()
        .take(3)
        .map(|c| format!("Explain {} and why it matters in this workspace.", c.title))
        .collect();
    if from_cards.is_empty() {
        vec![
            "Explain IDOR and how to test for it between two roles.".to_string(),
            "What makes a JWT weak, and what should I check first?".to_string(),
            "Walk me through testing a login form for account enumeration.".to_string(),
        ]
    } else {
        from_cards
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::{Actor, EventBus, EventKind};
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

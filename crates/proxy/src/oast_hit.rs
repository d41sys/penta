//! What is done with every callback, whichever listener or server it came to: canaries are
//! looked for and masked, it is written down, and a late one is told of.

use domain::{
    Actor, EventBus, EventKind, OastCallbackRecord, OastWritten, StoreError, WorkspaceStore,
};
use protect::StoredHoneytokens;
use serde_json::{Value, json};

/// Characters of an HTTP body that are kept.
const PREVIEW_CHARS: usize = 240;
const NOT_KEPT: &str = "[not kept: the honeytokens could not be read]";

/// A callback as it came in, nothing of it masked yet.
pub(crate) struct Arrived {
    pub token: String,
    /// What listener kinds are told apart by; empty for HTTP, which is labelled with a canary
    /// found in it.
    pub label: &'static str,
    pub method: String,
    pub path: String,
    pub headers_json: String,
    pub body: String,
    /// The body went on after what there is of it.
    pub cut: bool,
    pub remote_addr: String,
    pub at_ms: i64,
}

/// Text from outside as it can be shown, put in an issue or read by a model: control and
/// invisible characters become visible escapes, so nothing hides, reorders or fakes a line. At
/// most `max` characters of it.
#[must_use]
pub fn shown_received(text: &str, max: usize) -> String {
    fn hidden(c: char) -> bool {
        (c.is_control() && c != '\t')
            || matches!(
                c,
                '\u{00ad}'
                    | '\u{061c}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
    }
    let mut out = String::with_capacity(text.len().min(max) + 8);
    for (at, c) in text.chars().enumerate() {
        if at == max {
            out.push('…');
            break;
        }
        match c {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            c if hidden(c) => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// The start of an HTTP `body`, with a `…` where more of it came than is kept.
fn preview(body: &str, cut: bool) -> String {
    let mut chars = body.chars();
    let mut kept: String = chars.by_ref().take(PREVIEW_CHARS).collect();
    if cut || chars.next().is_some() {
        kept.push('…');
    }
    kept
}

/// The record of a callback, with the canaries in it counted and masked.
pub(crate) fn record_of(
    store: &WorkspaceStore,
    canaries: &StoredHoneytokens,
    mut arrived: Arrived,
) -> OastCallbackRecord {
    let caught = canaries.catch(
        &mut [
            &mut arrived.path,
            &mut arrived.token,
            &mut arrived.headers_json,
            &mut arrived.body,
        ],
        "oast_callback",
    );
    let canary = match caught {
        Ok(labels) => labels.into_iter().next().unwrap_or_default(),
        // Any part may hold a canary: only an id that was handed out is kept.
        Err(_) => {
            let known = matches!(store.oast_payload(&arrived.token), Ok(Some(_)));
            if !known {
                arrived.token = NOT_KEPT.to_string();
            }
            arrived.path = arrived.token.clone();
            arrived.headers_json = "[]".to_string();
            arrived.body = NOT_KEPT.to_string();
            String::new()
        }
    };
    OastCallbackRecord {
        id: 0,
        token: arrived.token,
        label: if arrived.label.is_empty() {
            canary
        } else {
            arrived.label.to_string()
        },
        method: arrived.method,
        path: arrived.path,
        headers_json: arrived.headers_json,
        body_preview: if arrived.label.is_empty() {
            preview(&arrived.body, arrived.cut)
        } else {
            arrived.body
        },
        remote_addr: arrived.remote_addr,
        timestamp_ms: arrived.at_ms,
    }
}

/// A callback to one of this computer's own listeners: written down and told of with `summary` and
/// what `more` says. One that cannot be written is lost: the person is told once until one can be
/// again, and no scan under way takes silence for an answer.
pub(crate) fn caught(
    store: &WorkspaceStore,
    bus: &EventBus,
    record: &OastCallbackRecord,
    summary: &str,
    more: Value,
) {
    let written = store.record_oast_callback(record);
    // One that is only counted says nothing of whether the workspace takes any.
    let tried = !matches!(written, Ok(OastWritten::Dropped { .. }));
    if tried && store.note_oast_callback(written.is_ok()) {
        bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "A callback could not be written to the workspace".to_string(),
            json!({ "oast": true, "unwritten": true }),
        );
    }
    match written {
        Ok(OastWritten::New(id)) => tell(store, bus, id, summary, more),
        Ok(OastWritten::Dropped { noted, after_quiet }) => tell_dropped(bus, noted, after_quiet),
        Ok(OastWritten::Repeat) | Err(_) => {}
    }
}

/// A payload was called more often than is kept: whoever shows how often looks again when the
/// count is written down, and the person hears of a call `after_quiet`. Nothing is told of each.
fn tell_dropped(bus: &EventBus, noted: bool, after_quiet: bool) {
    if noted || after_quiet {
        bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "A payload was called more often than is kept".to_string(),
            json!({ "oast": true, "only_counted": after_quiet }),
        );
    }
}

/// What a callback is told of as, when its listener says nothing more of it.
pub(crate) fn summary_of(record: &OastCallbackRecord) -> String {
    format!(
        "Callback: {} {} (id {})",
        record.method, record.path, record.token
    )
}

/// Write down a callback a server handed over, and tell of it. `seen_key` is what makes two
/// reports of one callback the same. `false` when it was a repeat, or one more than is kept.
///
/// # Errors
/// It could not be written, and is to be kept until it can.
pub(crate) fn keep(
    store: &WorkspaceStore,
    bus: &EventBus,
    record: &OastCallbackRecord,
    seen_key: &str,
) -> Result<bool, StoreError> {
    let written = store.record_oast_callback_once(record, seen_key)?;
    match written {
        OastWritten::New(id) => tell(store, bus, id, &summary_of(record), json!({})),
        OastWritten::Dropped { noted, after_quiet } => tell_dropped(bus, noted, after_quiet),
        OastWritten::Repeat => {}
    }
    Ok(written.id().is_some())
}

/// Publish the callback just written as `id`, after making the issue it proves when its scan is
/// over.
fn tell(store: &WorkspaceStore, bus: &EventBus, id: i64, summary: &str, mut payload: Value) {
    let late = crate::active::callback_came(store, bus, id);
    payload["oast"] = json!(true);
    payload["callback"] = json!(id);
    payload["late"] = json!(late);
    bus.publish_with_payload(
        Actor::System,
        EventKind::TrafficExchangeCaptured,
        shown_received(summary, 400),
        payload,
    );
}

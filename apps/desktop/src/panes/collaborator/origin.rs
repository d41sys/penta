//! Where an interaction came from: the requests that carried its payload, who sent them, the
//! input the payload was in, and the toast for one that comes late.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use domain::{OastAttempt, OastCallbackRecord, OastCount, OastPayload, WorkspaceStore};
use proxy::active::{CallbackTest, callback_test, payload_place, possible_attempts};
use proxy::shown_received;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, Strings, row};

use super::{CollaboratorInteraction, CollaboratorSnapshot, FACT_W, fact};
use crate::App;
use crate::host::{Host, now_ms};
use crate::panes::Pane;
use crate::panes::agent::model::ago;
use crate::panes::logger::tool_label;
use crate::panes::scans::{check_key, request_from_traffic};
use ui::{self, Kind, Tokens, space, text as role};

/// Requests the detail names, the newest.
const MAX_NAMED: usize = 5;
/// Characters of a request's target the table and a toast name.
const MAX_TARGET: usize = 120;
/// Late callbacks that come within this time of the first are told of together.
const TOGETHER: Duration = Duration::from_millis(400);

/// Who sent a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Sender {
    /// Every request that carried it, newest first.
    attempts: Vec<OastAttempt>,
    /// What the scan that made it tested with it.
    test: Option<CallbackTest>,
    /// Its callbacks come from a callback server, which has a clock of its own.
    of_server: bool,
    /// Callbacks to it since the list was cleared that were counted and not kept.
    dropped: u64,
}

impl Sender {
    /// The requests `hit` may come from, newest first.
    fn possible(&self, hit: &OastCallbackRecord) -> Vec<&OastAttempt> {
        possible_attempts(hit, &self.attempts, self.of_server)
    }
}

/// Where a payload was in a request.
pub(super) struct Place {
    payload: String,
    traffic_id: i64,
    words: Option<String>,
}

pub(super) fn senders(
    store: &WorkspaceStore,
    interactions: &[CollaboratorInteraction],
    listed: &[OastPayload],
    counts: &HashMap<String, OastCount>,
) -> Result<HashMap<String, Sender>, String> {
    let ids: HashSet<&str> = interactions
        .iter()
        .filter_map(|hit| hit.matched_identifier.as_deref())
        .collect();
    let listed: HashMap<&str, &OastPayload> = listed
        .iter()
        .map(|payload| (payload.id.as_str(), payload))
        .collect();
    let mut senders = HashMap::with_capacity(ids.len());
    for id in &ids {
        // The listed ones are a person's: no scan tests anything with them.
        let (test, of_server) = if let Some(payload) = listed.get(id) {
            (None, !payload.server.is_empty())
        } else {
            let payload = store.oast_payload(id).map_err(|e| e.to_string())?;
            payload.map_or((None, false), |payload| {
                (callback_test(&payload), !payload.server.is_empty())
            })
        };
        senders.insert(
            (*id).to_string(),
            Sender {
                attempts: Vec::new(),
                test,
                of_server,
                dropped: counts.get(*id).map_or(0, |count| count.dropped_since_clear),
            },
        );
    }
    let ids: Vec<&str> = ids.into_iter().collect();
    for attempt in store.oast_attempts(&ids).map_err(|e| e.to_string())? {
        if let Some(sender) = senders.get_mut(&attempt.payload_id) {
            sender.attempts.push(attempt);
        }
    }
    Ok(senders)
}

fn target(sent: &OastAttempt) -> String {
    shown_received(
        &format!("{} {}{}", sent.method, sent.host, sent.path),
        MAX_TARGET,
    )
}

/// The table's word on who sent the payload of `hit`. Several requests that may have caused it
/// are counted, not guessed between.
pub(super) fn sent_by(
    words: &Strings,
    snapshot: Option<&CollaboratorSnapshot>,
    hit: &CollaboratorInteraction,
) -> String {
    let Some(id) = &hit.matched_identifier else {
        return words.get("collaborator.sent.unknown").to_string();
    };
    let possible = snapshot
        .and_then(|snapshot| snapshot.senders.get(id))
        .map_or_else(Vec::new, |sender| sender.possible(&hit.record));
    match possible[..] {
        [] => words.get("collaborator.sent.unseen").to_string(),
        [sent] => format!("{}: {}", tool_label(sent.tool), target(sent)),
        _ => words.plural(
            "collaborator.sent.several",
            possible.len() as f64,
            &[("n", &possible.len())],
        ),
    }
}

impl Host {
    /// The input of exchange `traffic_id` that holds `payload`, in words.
    fn collaborator_place(
        &self,
        payload: String,
        traffic_id: i64,
    ) -> impl Future<Output = Option<String>> + Send + 'static {
        let (store, blobs) = (self.store.clone(), self.blobs.clone());
        async move {
            tokio::task::spawn_blocking(move || {
                // What is left of it will do: most payloads are in the address or a header.
                let request = request_from_traffic(&store, &blobs, traffic_id)
                    .unwrap_or_else(|left| left.request);
                Some(payload_place(&request, &payload)?.to_string())
            })
            .await
            .ok()
            .flatten()
        }
    }
}

/// Show interaction `id`, and look up where its payload was.
pub(super) fn choose(app: &mut App, id: i64) {
    app.collaborator.selected_interaction_id = Some(id);
    let Some(snapshot) = &app.collaborator.snapshot else {
        return;
    };
    let found = snapshot
        .interactions
        .iter()
        .find(|hit| hit.record.id == id)
        .and_then(|hit| {
            let payload = hit.matched_identifier.clone()?;
            let sender = snapshot.senders.get(&payload)?;
            let [sent] = sender.possible(&hit.record)[..] else {
                return None;
            };
            sender.test.is_none().then_some((payload, sent.traffic_id))
        });
    let (Some((payload, traffic_id)), Some(host)) = (found, app.host.clone()) else {
        return;
    };
    app.spawn(
        host.collaborator_place(payload.clone(), traffic_id),
        move |app, _, words| {
            app.collaborator.place = Some(Place {
                payload,
                traffic_id,
                words,
            });
        },
    );
}

/// The facts of the chosen interaction that say where it came from, each request with a way to
/// open it, and its height.
pub(super) fn facts(app: &App, cx: &Cx, hit: &CollaboratorInteraction) -> Vec<(f32, El<App>)> {
    let tk = Tokens::of(cx.theme());
    let (plain_h, open_h) = (tk.row_h, tk.control_h + 2.0 * space::XXS);
    let name = cx.text("collaborator.col.sent_by");
    let s = &app.collaborator;
    let sender = s
        .snapshot
        .as_ref()
        .zip(hit.matched_identifier.as_ref())
        .and_then(|(snapshot, id)| snapshot.senders.get(id));
    let not_kept = sender.filter(|sender| sender.dropped > 0).map(|sender| {
        let words = cx.plural(
            "collaborator.not_kept",
            sender.dropped as f64,
            &[("n", &sender.dropped)],
        );
        let name = cx.text("collaborator.fact.not_kept");
        (plain_h, fact(cx, "collaborator-d-not-kept", name, &words))
    });
    let Some(sender) = sender.filter(|sender| !sender.attempts.is_empty()) else {
        let words = sent_by(cx.strings(), s.snapshot.as_ref(), hit);
        let sent = (plain_h, fact(cx, "collaborator-d-sent", name, &words));
        return std::iter::once(sent).chain(not_kept).collect();
    };
    let possible = sender.possible(&hit.record);
    let only = match possible[..] {
        [only] => Some(only),
        _ => None,
    };
    let mut rows: Vec<(f32, El<App>)> = possible
        .iter()
        .take(MAX_NAMED)
        .enumerate()
        .map(|(at, sent)| {
            (
                open_h,
                request_fact(cx, if at == 0 { name } else { "" }, sent),
            )
        })
        .collect();
    let more = possible.len().saturating_sub(MAX_NAMED);
    if more > 0 {
        rows.push((
            plain_h,
            fact(
                cx,
                "collaborator-d-sent-more",
                "",
                &cx.plural("collaborator.sent.more", more as f64, &[("n", &more)]),
            ),
        ));
    }
    let input = match (&sender.test, only, &s.place) {
        (Some(test), ..) => Some(test.param.to_string()),
        (None, Some(only), Some(place))
            if place.traffic_id == only.traffic_id && place.payload == only.payload_id =>
        {
            place.words.clone()
        }
        _ => None,
    };
    if let Some(input) = input {
        rows.push((
            plain_h,
            fact(
                cx,
                "collaborator-d-input",
                cx.text("collaborator.fact.input"),
                &input,
            ),
        ));
    }
    if let Some(test) = &sender.test {
        rows.push((
            plain_h,
            fact(
                cx,
                "collaborator-d-test",
                cx.text("collaborator.fact.check"),
                cx.text(check_key(test.check)),
            ),
        ));
    }
    rows.extend(not_kept);
    rows
}

fn request_fact(cx: &Cx, name: &str, sent: &OastAttempt) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = sent.traffic_id;
    let words = format!("{}: {}", tool_label(sent.tool), target(sent));
    row()
        .key(format!("collaborator-d-sent-{id}"))
        .w_full()
        .gap(tk.gap)
        .pad_xy(0.0, space::XXS)
        .align(Align::Center)
        .child(
            role::label(t, name)
                .color(t.colors.text_muted)
                .w(FACT_W)
                .shrink(0.0),
        )
        .child(
            role::data(t, words.clone())
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .tooltip(words),
        )
        .child(
            ui::button(
                cx,
                &format!("collaborator-d-open-{id}"),
                cx.text("collaborator.sent.open"),
                Kind::Quiet,
            )
            .icon(Builtin::ExternalLink)
            .on_press(move |app: &mut App, act| {
                app.open_pane(act, Pane::History);
                crate::panes::history::apply_expression(app, &format!("id = {id}"));
            })
            .build(cx)
            .shrink(0.0),
        )
}

/// A callback nobody waits for any more came, written as `id`; `None` for one that was only
/// counted.
pub(super) fn tell_late(app: &mut App, id: Option<i64>) {
    app.collaborator.late.push(id);
    if app.collaborator.late.len() > 1 {
        return;
    }
    app.spawn(
        async { tokio::time::sleep(TOGETHER).await },
        |app, _, ()| {
            let came = std::mem::take(&mut app.collaborator.late);
            let [id] = came[..] else {
                let words = app.plural(
                    "collaborator.toast.late_many",
                    came.len() as f64,
                    &[("n", &came.len())],
                );
                app.toast(Tone::Warning, words);
                return;
            };
            let Some(id) = id else {
                let words = app.text("collaborator.toast.only_counted");
                app.toast(Tone::Warning, words);
                return;
            };
            let Some(store) = app.host.as_ref().map(|host| host.store.clone()) else {
                return;
            };
            app.spawn(
                async move {
                    tokio::task::spawn_blocking(move || {
                        let hit = store.oast_hit(id).ok()??;
                        let id = hit.payload_id.as_deref()?;
                        let attempts = store.oast_attempts(&[id]).ok()?;
                        let of_server = !store.oast_payload(id).ok()??.server.is_empty();
                        let sent = match possible_attempts(&hit.callback, &attempts, of_server)[..]
                        {
                            [sent] => Some(sent.clone()),
                            _ => None,
                        };
                        Some((hit.callback, sent))
                    })
                    .await
                    .ok()
                    .flatten()
                },
                |app, _, late| {
                    let Some((hit, sent)) = late else { return };
                    let from = shown_received(&hit.remote_addr, MAX_TARGET);
                    let words = match sent {
                        Some(sent) => app.format(
                            "collaborator.toast.late",
                            &[
                                ("from", &from),
                                ("request", &target(&sent)),
                                ("ago", &ago(&crate::i18n::words(), sent.sent_ms, now_ms())),
                            ],
                        ),
                        None => app.format("collaborator.toast.late_unsure", &[("from", &from)]),
                    };
                    app.toast(Tone::Warning, words);
                },
            );
        },
    );
}

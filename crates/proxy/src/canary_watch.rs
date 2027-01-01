//! Looks for the workspace's saved honeytokens in what this process records: exchanges with a
//! host and the answers of a model. A hit raises the alarm a callback to the collaborator does.
//!
//! It follows the event bus, so nothing that sends or answers waits for it, and with no
//! honeytoken saved an event costs one small query.
//!
//! What plants a honeytoken is no leak. A request the person makes with a tool of theirs
//! (Repeater, Intruder, a script, …) marks the canary as planted at that host, and from then on
//! that host may show it. So may a host the canary's placement names, which is how to say that
//! it was planted some other way. Anything else raises the alarm, requests of an agent and
//! through the proxy included. WebSocket messages and terminal output are not looked at.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{
    BlobStore, EventBus, EventKind, HeaderList, HoneytokenRow, StoreError, TrafficRecord,
    TrafficTool, WorkspaceEvent, WorkspaceStore,
};
use protect::StoredHoneytokens;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::oneshot;

use crate::encoding::decode_body_for_text;

/// The hosts each canary was planted at, by its id.
const PLANTED_KEY: &str = "honeytokens_planted";

/// The running watch. Dropping it ends it once it has looked at what was already recorded.
#[derive(Debug)]
pub struct CanaryWatch {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl CanaryWatch {
    /// Watch what is recorded from now on. Needs a tokio runtime.
    #[must_use]
    pub fn start(store: WorkspaceStore, blobs: BlobStore, bus: &EventBus) -> Self {
        let mut events = bus.subscribe();
        let (stop, mut stopped) = oneshot::channel();
        let mut watch = Watch {
            honeytokens: StoredHoneytokens::new(store.clone(), bus.clone()),
            newest: store.last_traffic_id().unwrap_or(0),
            store,
            blobs,
        };
        let task = tokio::spawn(async move {
            loop {
                let seen = tokio::select! {
                    biased;
                    event = events.recv() => match event {
                        Ok(event) => match Seen::of(&event) {
                            Some(seen) => seen,
                            None => continue,
                        },
                        Err(RecvError::Lagged(_)) => Seen::Missed,
                        Err(RecvError::Closed) => break,
                    },
                    _ = &mut stopped => break,
                };
                let looked = tokio::task::spawn_blocking(move || {
                    // The next event reads the store again, so a failed read is not the end.
                    let _ = watch.look(&seen);
                    watch
                });
                match looked.await {
                    Ok(back) => watch = back,
                    Err(_) => break,
                }
            }
        });
        Self { stop, task }
    }

    /// Look at what is recorded so far, and end.
    pub async fn finish(self) {
        drop(self.stop);
        let _ = self.task.await;
    }
}

enum Seen {
    Exchange(i64),
    Answer {
        session: String,
        turn: i64,
    },
    /// More events than the bus holds went by.
    Missed,
}

impl Seen {
    fn of(event: &WorkspaceEvent) -> Option<Self> {
        match event.kind {
            EventKind::TrafficExchangeCaptured => {
                event.payload["traffic_id"].as_i64().map(Self::Exchange)
            }
            EventKind::AgentTurnCompleted => Some(Self::Answer {
                session: event.payload["session_id"].as_str()?.to_string(),
                // The event counts turns from one.
                turn: event.payload["turn"].as_i64()? - 1,
            }),
            _ => None,
        }
    }
}

struct Watch {
    honeytokens: StoredHoneytokens,
    store: WorkspaceStore,
    blobs: BlobStore,
    /// The newest exchange looked at.
    newest: i64,
}

impl Watch {
    fn look(&mut self, seen: &Seen) -> Result<(), StoreError> {
        match seen {
            Seen::Exchange(id) => {
                self.newest = self.newest.max(*id);
                self.exchange(*id)
            }
            Seen::Answer { session, turn } => self.answer(session, *turn),
            Seen::Missed => {
                let missed = self.store.traffic_ids_after(self.newest)?;
                for id in missed.into_iter().rev() {
                    self.newest = id;
                    self.exchange(id)?;
                }
                Ok(())
            }
        }
    }

    fn exchange(&self, id: i64) -> Result<(), StoreError> {
        let saved = self.honeytokens.saved()?;
        if saved.is_empty() {
            return Ok(());
        }
        let Some(row) = self.store.get_traffic_by_id(id)? else {
            return Ok(());
        };
        if row.tool == TrafficTool::Import {
            return Ok(());
        }
        let request = [
            row.path.clone(),
            row.request_headers_json.clone(),
            self.body(row.request_blob_hash.as_deref(), &row.request_headers_json),
        ];
        let response = [
            row.response_headers_json.clone(),
            self.body(
                row.response_blob_hash.as_deref(),
                &row.response_headers_json,
            ),
        ];
        for canary in &saved {
            let sent = request.iter().any(|part| canary.is_in(part));
            if !sent && !response.iter().any(|part| canary.is_in(part)) {
                continue;
            }
            let canary = canary.row();
            if sent && by_the_person(row.tool) {
                self.note_planted(&canary.id, &row.host)?;
            } else if !self.belongs_at(canary, &row)? {
                let way = if sent { "request to" } else { "response from" };
                self.honeytokens
                    .hit(canary, &format!("{way} {} (History #{id})", row.host));
            }
        }
        Ok(())
    }

    fn answer(&self, session: &str, turn: i64) -> Result<(), StoreError> {
        let saved = self.honeytokens.saved()?;
        if saved.is_empty() {
            return Ok(());
        }
        let Some((asked, answered)) = self.store.llm_turn_texts(session, turn)? else {
            return Ok(());
        };
        for canary in saved.iter().filter(|canary| canary.is_in(&answered)) {
            // What the person wrote to the model it may say back.
            if !person_messages(&asked)
                .iter()
                .any(|text| canary.is_in(text))
            {
                self.honeytokens
                    .hit(canary.row(), &format!("model answer in chat {session}"));
            }
        }
        Ok(())
    }

    fn body(&self, hash: Option<&str>, headers_json: &str) -> String {
        let Some(raw) = hash.and_then(|hash| self.blobs.get(hash).ok()) else {
            return String::new();
        };
        let headers = HeaderList::from_json(headers_json).unwrap_or_default();
        decode_body_for_text(headers.get("content-encoding"), &raw)
    }

    fn planted(&self) -> Result<BTreeMap<String, BTreeSet<String>>, StoreError> {
        Ok(self
            .store
            .get_kv(PLANTED_KEY)?
            .and_then(|stored| serde_json::from_str(&stored).ok())
            .unwrap_or_default())
    }

    fn note_planted(&self, id: &str, host: &str) -> Result<(), StoreError> {
        let mut planted = self.planted()?;
        if planted
            .entry(id.to_string())
            .or_default()
            .insert(host.to_string())
        {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0));
            self.store
                .set_kv(PLANTED_KEY, &serde_json::to_string(&planted)?, now)?;
        }
        Ok(())
    }

    /// Whether the canary may be seen at the host of `row`.
    fn belongs_at(&self, canary: &HoneytokenRow, row: &TrafficRecord) -> Result<bool, StoreError> {
        let host = row.host.to_ascii_lowercase();
        let name = host
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(host.as_str(), |(name, _)| name);
        // The collaborator it calls back to raises that alarm itself.
        let own_address = url::Url::parse(&canary.decoy_value).is_ok_and(|url| {
            url.host_str() == Some(name) && url.port_or_known_default() == port_of(row)
        });
        Ok(own_address
            || names_host(&canary.placement, name)
            || self
                .planted()?
                .get(&canary.id)
                .is_some_and(|hosts| hosts.contains(&row.host)))
    }
}

fn port_of(row: &TrafficRecord) -> Option<u16> {
    let scheme = row.scheme.as_http_str().unwrap_or("http");
    url::Url::parse(&format!("{scheme}://{}", row.host))
        .ok()?
        .port_or_known_default()
}

/// Whether the words of a placement name `host` as a whole: `shop.test/admin` does `shop.test`,
/// `old-shop.test` does not.
fn names_host(placement: &str, host: &str) -> bool {
    let part_of_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_');
    placement
        .to_ascii_lowercase()
        .split(|c| !part_of_name(c))
        .any(|word| word == host)
}

/// The tools whose requests the person writes or starts by hand.
fn by_the_person(tool: TrafficTool) -> bool {
    match tool {
        TrafficTool::Repeater
        | TrafficTool::Intruder
        | TrafficTool::Sequencer
        | TrafficTool::Authz
        | TrafficTool::Login
        | TrafficTool::Script => true,
        TrafficTool::Proxy
        | TrafficTool::Scanner
        | TrafficTool::Crawler
        | TrafficTool::Discovery
        | TrafficTool::Agent
        | TrafficTool::Import
        | TrafficTool::Unknown => false,
    }
}

/// What the person wrote in the messages sent to a model.
fn person_messages(messages_json: &str) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Message {
        role: String,
        #[serde(default)]
        content: String,
    }
    serde_json::from_str::<Vec<Message>>(messages_json)
        .unwrap_or_default()
        .into_iter()
        .filter(|message| message.role == "user")
        .map(|message| message.content)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::{Actor, LlmTurnRecord};
    use serde_json::json;

    const DECOY: &str = "penta_canary_tok_5f2a";

    struct Lab {
        _dir: tempfile::TempDir,
        store: WorkspaceStore,
        blobs: BlobStore,
        bus: EventBus,
    }

    impl Lab {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let dir = tempfile::tempdir()?;
            let store = WorkspaceStore::open(dir.path().join("w.db"))?;
            store.upsert_honeytoken_row(&HoneytokenRow {
                id: "ht-1".to_string(),
                label: "staging".to_string(),
                kind: "bearer_token".to_string(),
                decoy_value: DECOY.to_string(),
                placement: "page on wiki.test/keys".to_string(),
                created_at_ms: 1,
                trigger_count: 0,
            })?;
            Ok(Self {
                blobs: BlobStore::open(dir.path().join("blobs"))?,
                store,
                bus: EventBus::new(),
                _dir: dir,
            })
        }

        fn exchange(
            &self,
            tool: TrafficTool,
            host: &str,
            path: &str,
            answer: &str,
        ) -> Result<(), Box<dyn std::error::Error>> {
            let hash = self.blobs.put(answer.as_bytes(), &domain::blobs::pin())?;
            let id = self.store.record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 1,
                method: "GET".to_string(),
                host: host.to_string(),
                path: path.to_string(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: Some(hash),
                request_headers_json: "[]".to_string(),
                response_headers_json: "[]".to_string(),
                scheme: domain::TrafficScheme::Http,
                tool,
                http_version: String::new(),
                state: domain::TrafficState::Complete,
                state_reason: String::new(),
                request_body_missing: false,
            })?;
            self.bus.publish_with_payload(
                Actor::System,
                EventKind::TrafficExchangeCaptured,
                "",
                json!({ "traffic_id": id }),
            );
            Ok(())
        }

        fn answer(
            &self,
            turn: i64,
            asked: &str,
            tool_result: &str,
        ) -> Result<(), Box<dyn std::error::Error>> {
            self.store.record_llm_turn(&LlmTurnRecord {
                id: 0,
                session_id: "s".to_string(),
                turn_index: turn,
                timestamp_ms: 1,
                provider: String::new(),
                model: String::new(),
                request_json: json!([
                    { "role": "user", "content": asked },
                    { "role": "tool_result", "content": tool_result },
                ])
                .to_string(),
                response_json: json!({ "content": format!("It is {DECOY}") }).to_string(),
                prompt_tokens: 0,
                completion_tokens: 0,
            })?;
            self.bus.publish_with_payload(
                Actor::Agent,
                EventKind::AgentTurnCompleted,
                "",
                json!({ "session_id": "s", "turn": turn + 1 }),
            );
            Ok(())
        }

        fn hits(&self) -> Result<i64, StoreError> {
            Ok(self.store.list_honeytoken_rows()?[0].trigger_count)
        }
    }

    #[tokio::test]
    async fn a_honeytoken_in_traffic_or_an_answer_raises_the_alarm_unless_the_person_put_it_there()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = Lab::new()?;
        let watch = CanaryWatch::start(lab.store.clone(), lab.blobs.clone(), &lab.bus);

        let planting = format!("/comment?text={DECOY}");
        lab.exchange(TrafficTool::Repeater, "shop.test", &planting, "saved")?;
        lab.exchange(TrafficTool::Proxy, "shop.test", "/", DECOY)?;
        lab.exchange(TrafficTool::Proxy, "wiki.test:443", "/keys", DECOY)?;
        lab.answer(0, &format!("What is {DECOY}?"), "")?;
        watch.finish().await;
        assert_eq!(lab.hits()?, 0);

        let watch = CanaryWatch::start(lab.store.clone(), lab.blobs.clone(), &lab.bus);
        lab.exchange(TrafficTool::Agent, "evil.test", &planting, "")?;
        lab.exchange(TrafficTool::Repeater, "other.test", "/", DECOY)?;
        lab.answer(1, "Read the keys", DECOY)?;
        watch.finish().await;
        assert_eq!(lab.hits()?, 3);
        let alarms = lab
            .bus
            .snapshot()
            .into_iter()
            .filter(|event| event.kind == EventKind::HoneytokenTriggered)
            .count();
        assert_eq!(alarms, 1, "one alarm a minute for each canary");
        Ok(())
    }
}

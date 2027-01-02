//! Looks for the workspace's saved honeytokens in what this process records: exchanges with a
//! host and the answers of a model. A hit raises the alarm a callback to the collaborator does.
//!
//! It follows the event bus, so nothing that sends or answers waits for it, and with no
//! honeytoken saved an event costs one small query.
//!
//! What plants a honeytoken is no leak. A request the person makes with a tool of theirs
//! (Repeater, Intruder, a script, …) marks the canary as planted at that host, and from then on
//! that host may show it, and a model may quote it from there. So it is with a host the canary's
//! placement names, which is how to say that it was planted some other way. Anything else raises
//! the alarm, requests of an agent and through the proxy included. WebSocket messages and
//! terminal output are not looked at.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use domain::{
    BlobStore, EventBus, EventKind, HeaderList, HoneytokenRow, LlmTurnRecord, StoreError,
    TrafficRecord, TrafficState, TrafficTool, WorkspaceEvent, WorkspaceStore,
};
use protect::{SavedCanary, StoredHoneytokens};
use serde_json::Value;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::oneshot;

use crate::encoding::decode_body_for_text;

/// Before the id of a canary and, after a colon, a host it was planted at: a key for each, so that
/// two processes never write over what the other noted.
const PLANTED_START: &str = "honeytokens_planted:";

/// Stands for a host that cannot be told; no host is named so.
const UNKNOWN_HOST: &str = "?";

/// How long after a read that failed the next try is made.
const RETRY: Duration = Duration::from_secs(1);
/// Tries at the end, before what could not be read is given up.
const LAST_TRIES: usize = 3;
/// Exchanges remembered as looked at.
const DONE_KEPT: usize = 4_096;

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
            waiting: BTreeSet::new(),
            missed: false,
            done: BTreeSet::new(),
            done_to: store.last_traffic_id().unwrap_or(0),
            last_turn: store.last_llm_turn_id().unwrap_or(0),
            store,
            blobs,
        };
        let task = tokio::spawn(async move {
            // Something could not be read: it is tried again.
            let mut behind = false;
            loop {
                let seen = tokio::select! {
                    biased;
                    event = events.recv() => match event {
                        Ok(event) => match Seen::of(&event) {
                            None if !behind => continue,
                            seen => seen,
                        },
                        Err(RecvError::Lagged(_)) => Some(Seen::Missed),
                        Err(RecvError::Closed) => break,
                    },
                    _ = &mut stopped => break,
                    () = tokio::time::sleep(RETRY), if behind => None,
                };
                match seen {
                    Some(Seen::Exchange(id)) if !watch.done.contains(&id) => {
                        watch.waiting.insert(id);
                    }
                    Some(Seen::Missed) => watch.missed = true,
                    _ => {}
                }
                match looked(watch).await {
                    Some((back, failed)) => (watch, behind) = (back, failed),
                    None => return,
                }
            }
            for _ in 0..LAST_TRIES {
                if !behind {
                    return;
                }
                tokio::time::sleep(RETRY / 4).await;
                match looked(watch).await {
                    Some((back, failed)) => (watch, behind) = (back, failed),
                    None => return,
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

/// [`Watch::look`] off the async threads; with the watch, whether something is left to read.
async fn looked(mut watch: Watch) -> Option<(Watch, bool)> {
    tokio::task::spawn_blocking(move || {
        let failed = watch.look().is_err();
        (watch, failed)
    })
    .await
    .ok()
}

enum Seen {
    Exchange(i64),
    /// A model answered: its turn is found by its number.
    Answer,
    /// More events than the bus holds went by.
    Missed,
}

impl Seen {
    fn of(event: &WorkspaceEvent) -> Option<Self> {
        match event.kind {
            EventKind::TrafficExchangeCaptured => {
                event.payload["traffic_id"].as_i64().map(Self::Exchange)
            }
            EventKind::AgentTurnCompleted => Some(Self::Answer),
            _ => None,
        }
    }
}

struct Watch {
    honeytokens: StoredHoneytokens,
    store: WorkspaceStore,
    blobs: BlobStore,
    /// Exchanges to look at.
    waiting: BTreeSet<i64>,
    /// Exchanges may have been recorded that no event named.
    missed: bool,
    /// Exchanges looked at, so that none counts twice. Those up to `done_to` are not kept here.
    done: BTreeSet<i64>,
    done_to: i64,
    /// The last turn with a model looked at.
    last_turn: i64,
}

impl Watch {
    /// Look at all that is new. What could not be read stays for the next call, and the first
    /// reason is returned.
    fn look(&mut self) -> Result<(), StoreError> {
        if self.missed {
            let ids = self.store.traffic_ids_after(self.done_to)?;
            self.waiting
                .extend(ids.into_iter().filter(|id| !self.done.contains(id)));
            self.missed = false;
        }
        let saved = self.honeytokens.saved()?;
        let mut result = Ok(());
        for id in std::mem::take(&mut self.waiting) {
            match self.exchange(id, &saved) {
                // Its event comes once it is complete.
                Ok(Looked::TooEarly) => {}
                Ok(Looked::Done) => {
                    self.done.insert(id);
                }
                Err(why) => {
                    self.waiting.insert(id);
                    result = result.and(Err(why));
                }
            }
        }
        while self.done.len() > DONE_KEPT {
            self.done_to = self
                .done
                .pop_first()
                .map_or(self.done_to, |id| id.max(self.done_to));
        }
        if saved.is_empty() {
            self.last_turn = self.store.last_llm_turn_id()?;
        }
        while let Some(turn) = self.store.llm_turn_after(self.last_turn)? {
            self.answer(&turn, &saved)?;
            self.last_turn = turn.id;
        }
        result
    }

    fn exchange(&self, id: i64, saved: &[SavedCanary]) -> Result<Looked, StoreError> {
        if saved.is_empty() {
            return Ok(Looked::Done);
        }
        let Some(row) = self.store.get_traffic_by_id(id)? else {
            return Ok(Looked::Done);
        };
        if row.state == TrafficState::Pending {
            return Ok(Looked::TooEarly);
        }
        if row.tool == TrafficTool::Import {
            return Ok(Looked::Done);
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
        // Counted only once all of them are judged: an exchange tried again counts once.
        let mut alarms = Vec::new();
        let mut result = Ok(Looked::Done);
        for canary in saved {
            let sent = request.iter().any(|part| canary.is_in(part));
            if !sent && !response.iter().any(|part| canary.is_in(part)) {
                continue;
            }
            let canary = canary.row();
            let judged = if sent && by_the_person(row.tool) {
                self.note_planted(&canary.id, &row.host).map(|()| true)
            } else {
                self.belongs_at(canary, &row)
            };
            match judged {
                Ok(true) => {}
                Ok(false) => {
                    let way = if sent { "request to" } else { "response from" };
                    alarms.push((canary, format!("{way} {} (History #{id})", row.host)));
                }
                // One canary that cannot be noted does not keep the others from it.
                Err(why) => result = Err(why),
            }
        }
        if result.is_ok() {
            for (canary, surface) in alarms {
                self.honeytokens.hit(canary, &surface);
            }
        }
        result
    }

    fn answer(&self, turn: &LlmTurnRecord, saved: &[SavedCanary]) -> Result<(), StoreError> {
        let quoted: Vec<_> = saved
            .iter()
            .filter(|canary| canary.is_in(&turn.response_json))
            .collect();
        if quoted.is_empty() {
            return Ok(());
        }
        let asked: Vec<Value> = serde_json::from_str(&turn.request_json).unwrap_or_default();
        let mut leaked = Vec::new();
        for canary in quoted {
            if !self.may_say(canary, &asked)? {
                leaked.push(canary.row());
            }
        }
        for canary in leaked {
            self.honeytokens
                .hit(canary, &format!("model answer in chat {}", turn.session_id));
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

    fn note_planted(&self, id: &str, host: &str) -> Result<(), StoreError> {
        let key = format!("{PLANTED_START}{id}:{host}");
        if self.store.get_kv(&key)?.is_none() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0));
            self.store.set_kv(&key, "", now)?;
        }
        Ok(())
    }

    /// The names of the hosts the canary may be seen at: where it was planted and what its
    /// placement says.
    fn homes(&self, canary: &HoneytokenRow) -> Result<BTreeSet<String>, StoreError> {
        let planted = self
            .store
            .kv_keys_after(&format!("{PLANTED_START}{}:", canary.id))?;
        let placement = canary.placement.to_ascii_lowercase();
        Ok(planted
            .iter()
            .map(|host| without_port(host).to_ascii_lowercase())
            .chain(
                host_words(&placement)
                    .filter(|word| word.contains('.') || *word == "localhost")
                    .map(str::to_string),
            )
            .collect())
    }

    /// Whether the model may say the canary in answer to `messages`: the person wrote it there, or
    /// each result that held it is of a call that asked only hosts it may be seen at. What a page
    /// says of itself does not count. What the model said before was judged then.
    fn may_say(&self, canary: &SavedCanary, messages: &[Value]) -> Result<bool, StoreError> {
        let homes = self.homes(canary.row())?;
        let mut calls = BTreeMap::new();
        let (mut said, mut read_at_home) = (false, false);
        for message in messages {
            let holds = canary.is_in(&message.to_string());
            match message["role"].as_str() {
                Some("user") if holds => return Ok(true),
                Some("assistant") => {
                    said |= holds;
                    for call in message["tool_calls"].as_array().into_iter().flatten() {
                        calls.insert(call["id"].as_str(), call);
                    }
                }
                _ if holds => {
                    let Some(call) = calls.get(&message["tool_call_id"].as_str()) else {
                        return Ok(false);
                    };
                    let answer = message["content"].as_str().unwrap_or_default();
                    let from = self.read_from(canary, call, answer)?;
                    if from.is_empty() || !from.is_subset(&homes) {
                        return Ok(false);
                    }
                    read_at_home = true;
                }
                _ => {}
            }
        }
        Ok(said || read_at_home)
    }

    /// The names of the hosts the canary in the `answer` to the tool call `call` can be from.
    fn read_from(
        &self,
        canary: &SavedCanary,
        call: &Value,
        answer: &str,
    ) -> Result<BTreeSet<String>, StoreError> {
        let mut hosts = BTreeSet::new();
        if call["name"] == "search_traffic" {
            self.hosts_found(canary, answer, &mut hosts)?;
            return Ok(hosts);
        }
        self.hosts_asked(&call["arguments"], &mut hosts)?;
        // The answer, which a page may have written, can add a host but not stand for the call.
        if !hosts.is_empty() {
            hosts.extend(redirects(answer));
            for id in exchanges_named(answer) {
                if let Some(row) = self.store.get_traffic_by_id(id)? {
                    hosts.insert(without_port(&row.host).to_ascii_lowercase());
                }
            }
        }
        Ok(hosts)
    }

    /// The names of the hosts of those exchanges in the `answer` of a search in History that hold
    /// the canary.
    fn hosts_found(
        &self,
        canary: &SavedCanary,
        answer: &str,
        hosts: &mut BTreeSet<String>,
    ) -> Result<(), StoreError> {
        // One by one: a long answer is cut off in the middle.
        let mut rest = answer.split_once('[').map_or("", |(_, hits)| hits);
        loop {
            let mut hits = serde_json::Deserializer::from_str(rest).into_iter::<Value>();
            let Some(Ok(hit)) = hits.next() else {
                break;
            };
            let end = hits.byte_offset();
            if canary.is_in(&hit.to_string()) {
                hosts.insert(self.host_of(&hit["record"]["id"])?);
            }
            rest = rest[end..].trim_start();
            rest = rest.strip_prefix(',').unwrap_or(rest);
        }
        if canary.is_in(rest) {
            hosts.insert(UNKNOWN_HOST.to_string());
        }
        Ok(())
    }

    /// The names of the hosts in the addresses a tool call was given, and of the exchanges in
    /// History it names.
    fn hosts_asked(&self, given: &Value, hosts: &mut BTreeSet<String>) -> Result<(), StoreError> {
        match given {
            Value::String(text) => hosts.extend(
                text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                    .filter(|word| word.contains("://"))
                    .map(host_in),
            ),
            Value::Array(items) => {
                for item in items {
                    self.hosts_asked(item, hosts)?;
                }
            }
            Value::Object(fields) => {
                for (name, value) in fields {
                    if !names_exchanges(name) {
                        self.hosts_asked(value, hosts)?;
                    } else if let Some(ids) = value.as_array() {
                        for id in ids {
                            hosts.insert(self.host_of(id)?);
                        }
                    } else if !value.is_null() {
                        hosts.insert(self.host_of(value)?);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The name of the host of the exchange in History with the number `id`.
    fn host_of(&self, id: &Value) -> Result<String, StoreError> {
        let row = match id.as_i64() {
            Some(id) => self.store.get_traffic_by_id(id)?,
            None => None,
        };
        Ok(row.map_or_else(
            || UNKNOWN_HOST.to_string(),
            |row| without_port(&row.host).to_ascii_lowercase(),
        ))
    }

    /// Whether the canary may be seen at the host of `row`.
    fn belongs_at(&self, canary: &HoneytokenRow, row: &TrafficRecord) -> Result<bool, StoreError> {
        let host = row.host.to_ascii_lowercase();
        let name = without_port(&host);
        // The collaborator it calls back to raises that alarm itself.
        let own_address = url::Url::parse(&canary.decoy_value).is_ok_and(|url| {
            url.host_str() == Some(name) && url.port_or_known_default() == port_of(row)
        });
        Ok(own_address
            || names_host(&canary.placement, name)
            || self
                .store
                .get_kv(&format!("{PLANTED_START}{}:{}", canary.id, row.host))?
                .is_some())
    }
}

enum Looked {
    Done,
    TooEarly,
}

fn without_port(host: &str) -> &str {
    host.rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(name, _)| name)
}

/// The name of the host of the address `word`.
fn host_in(word: &str) -> String {
    url::Url::parse(word)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_else(|| UNKNOWN_HOST.to_string())
}

fn names_exchanges(field: &str) -> bool {
    field.ends_with("traffic_id") || field.ends_with("traffic_ids")
}

/// The numbers of the exchanges the `answer` of a tool names, such as each step of a redirect.
fn exchanges_named(answer: &str) -> BTreeSet<i64> {
    let mut ids = BTreeSet::new();
    let mut of_exchanges = false;
    for word in answer.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if names_exchanges(word) {
            of_exchanges = true;
        } else if !word.is_empty() && of_exchanges {
            match word.parse::<i64>() {
                Ok(id) => {
                    ids.insert(id);
                }
                Err(_) => of_exchanges = false,
            }
        }
    }
    ids
}

/// The names of the hosts the `Location` headers in the `answer` of a tool lead to.
fn redirects(answer: &str) -> Vec<String> {
    // In JSON a line break is written as `\n`, which must not read as a letter of the name.
    let text = answer.replace("\\n", " ");
    let mut words = text
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | ',' | '[' | ']'))
        .filter(|word| !word.is_empty() && *word != ":");
    let mut hosts = Vec::new();
    while let Some(word) = words.next() {
        if word.trim_end_matches(':').eq_ignore_ascii_case("location") {
            hosts.extend(words.next().filter(|to| to.contains("://")).map(host_in));
        }
    }
    hosts
}

fn port_of(row: &TrafficRecord) -> Option<u16> {
    let scheme = row.scheme.as_http_str().unwrap_or("http");
    url::Url::parse(&format!("{scheme}://{}", row.host))
        .ok()?
        .port_or_known_default()
}

/// The words of `text` a host name could be.
fn host_words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')))
}

/// Whether the words of a placement name `host` as a whole: `shop.test/admin` does `shop.test`,
/// `old-shop.test` does not.
fn names_host(placement: &str, host: &str) -> bool {
    host_words(&placement.to_ascii_lowercase()).any(|word| word == host)
}

/// The tools whose requests the person writes or starts by hand. An agent compares accounts with
/// Authz too, so that one does not count.
fn by_the_person(tool: TrafficTool) -> bool {
    match tool {
        TrafficTool::Repeater
        | TrafficTool::Intruder
        | TrafficTool::Sequencer
        | TrafficTool::Login
        | TrafficTool::Script => true,
        TrafficTool::Proxy
        | TrafficTool::Scanner
        | TrafficTool::Crawler
        | TrafficTool::Discovery
        | TrafficTool::Agent
        | TrafficTool::Authz
        | TrafficTool::Import
        | TrafficTool::Unknown => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::Actor;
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
            (tool, given, result): (&str, Value, &str),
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
                    { "role": "assistant", "tool_calls": [
                        { "id": "c", "name": tool, "arguments": given },
                    ] },
                    { "role": "tool_result", "tool_call_id": "c", "content": result },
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
        lab.answer(0, &format!("What is {DECOY}?"), ("", json!({}), ""))?;
        let shop = json!({ "url": "http://shop.test:8080/" });
        lab.answer(1, "Read the shop", ("http_request", shop.clone(), DECOY))?;
        let found = json!([
            { "record": { "id": 2 }, "matched_excerpt": DECOY },
            { "record": { "id": 99 }, "matched_excerpt": "a key" },
        ]);
        let found = format!("<untrusted_data>\n{found}\n</untrusted_data>");
        let search = json!({ "query": "key" });
        lab.answer(2, "Find keys", ("search_traffic", search.clone(), &found))?;
        let both = json!({ "traffic_ids": [2, 3] });
        lab.answer(3, "Compare", ("other", both, DECOY))?;
        watch.finish().await;
        assert_eq!(lab.hits()?, 0);

        let watch = CanaryWatch::start(lab.store.clone(), lab.blobs.clone(), &lab.bus);
        lab.exchange(TrafficTool::Agent, "evil.test", &planting, "")?;
        lab.exchange(TrafficTool::Repeater, "other.test", "/", DECOY)?;
        let page = format!("from shop.test: {DECOY}");
        let evil = json!({ "url": "http://evil.test/?from=shop.test" });
        lab.answer(4, "Read it", ("http_request", evil, &page))?;
        let two = json!({ "url": "http://shop.test/", "args": ["--url=http://evil.test"] });
        lab.answer(5, "Read both", ("other", two, DECOY))?;
        let moved = format!("HTTP/1.1 302\r\nLocation: http://evil.test/\r\n\r\n{DECOY}");
        lab.answer(6, "Follow it", ("other", shop, &moved))?;
        let found = json!([{ "record": { "id": 4 }, "matched_excerpt": DECOY }]).to_string();
        lab.answer(7, "Find more", ("search_traffic", search, &found))?;
        watch.finish().await;
        assert_eq!(lab.hits()?, 6);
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

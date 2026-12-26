//! What an agent may read of a workspace: the built-in one and one outside, over MCP, both
//! mask what they are given with the secrets learned here, so that what one of them hides the
//! other does not show.
//!
//! History is read newest first, within a budget, once: later calls read only what is new.
//! Credentials of roles, saved identities and cookie jars are always known, and an exchange a
//! tool is about to quote is always read in full.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use domain::{
    BlobStore, HeaderList, TrafficRecord, TrafficState, WorkspaceStore, is_credential_header,
    is_csrf_name, is_ordinary_value,
};
use protect::{
    AgentVaultBroker, KnownSecrets, ModelVisibleScrubber, header_secrets, is_ordinary_cookie,
};
use serde_json::Value;

use crate::credential_names::{is_credential_name, is_secret_field, is_secret_in_url};
use crate::encoding::{DEFAULT_MAX_DECODED_BYTES, EncodingError, decode_http_body};

/// What the newest unread part of History is read within, in exchanges and in body bytes.
const MAX_EXCHANGES: usize = 20_000;
const MAX_BYTES: u64 = 200 * 1024 * 1024;
/// A longer body is read only when a tool is about to quote it.
const MAX_BODY_BYTES: u64 = 256 * 1024;
/// The most values kept from the History found on the first read; what is recorded later, and
/// roles, identities and cookie jars, are not counted.
const MAX_VALUES: usize = 20_000;
/// The most values taken from one exchange, its headers first: a page cannot fill the memory
/// with tokens of its own making.
const MAX_VALUES_PER_EXCHANGE: usize = 100;

/// What has been read so far.
#[derive(Default)]
struct State {
    /// Every exchange up to this id is settled.
    floor: i64,
    /// The exchanges above `floor` that are.
    read: HashSet<i64>,
    /// Read again: they waited for their response, or a body could not be read.
    again: HashSet<i64>,
    secrets: KnownSecrets,
    /// The newest exchange there was at the first read.
    backfill_to: Option<i64>,
    /// How many of the values came from History up to there.
    from_backfill: usize,
    /// The exchanges learned in full, which are not read again when quoted.
    whole: HashSet<i64>,
    /// Set once something was left unread, until it has been said.
    notice: Option<bool>,
}

impl State {
    /// Keep credentials a role, identity or jar holds, or a tool is about to quote.
    fn add(&mut self, values: Vec<String>) {
        for value in values {
            self.secrets.add(&value, true);
        }
    }

    /// Keep what reading the exchange `id` of History gave.
    fn add_read(&mut self, id: i64, mut values: Vec<String>) {
        if values.len() > MAX_VALUES_PER_EXCHANGE {
            values.truncate(MAX_VALUES_PER_EXCHANGE);
            self.left_unread();
        }
        let backfill = self.backfill_to.is_some_and(|newest| id <= newest);
        for value in values {
            if !backfill {
                self.secrets.add(&value, false);
            } else if self.from_backfill < MAX_VALUES {
                let before = self.secrets.len();
                self.secrets.add(&value, false);
                self.from_backfill += self.secrets.len() - before;
            } else {
                self.left_unread();
            }
        }
    }

    fn left_unread(&mut self) {
        self.notice.get_or_insert(true);
    }
}

/// The vault an agent sends with and the secrets it has learned from the workspace.
pub struct ModelView {
    /// Holds the credentials of the roles the agent sends as, and the key of the stand-ins.
    pub vault: AgentVaultBroker,
    state: Mutex<State>,
}

impl std::fmt::Debug for ModelView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelView").finish_non_exhaustive()
    }
}

impl ModelView {
    #[must_use]
    pub fn new(vault: AgentVaultBroker) -> Self {
        Self {
            vault,
            state: Mutex::default(),
        }
    }

    /// A view over a vault of its own, whose stand-ins are made with `mask_key`.
    #[must_use]
    pub fn keyed(mask_key: [u8; 32]) -> Self {
        Self::new(AgentVaultBroker::ephemeral().with_mask_key(mask_key))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Read the secrets of what has been recorded or saved since the last call.
    ///
    /// # Errors
    /// The workspace cannot be read. What was read before the error is kept.
    pub fn learn(&self, store: &WorkspaceStore, blobs: Option<&BlobStore>) -> Result<(), String> {
        let mut state = self.state();
        let ids = store
            .traffic_ids_after(state.floor)
            .map_err(|e| e.to_string())?;
        state
            .backfill_to
            .get_or_insert(ids.first().copied().unwrap_or(0));
        let (mut exchanges, mut bytes) = (0_usize, 0_u64);
        // New ones first: those waiting to be read again cannot use up the budget.
        let again: Vec<i64> = state.again.iter().copied().collect();
        for id in ids.iter().copied().chain(again) {
            if state.read.contains(&id) || (id <= state.floor && !state.again.contains(&id)) {
                continue;
            }
            if exchanges >= MAX_EXCHANGES || bytes >= MAX_BYTES {
                state.left_unread();
                break;
            }
            let Some(record) = store.get_traffic_by_id(id).map_err(|e| e.to_string())? else {
                state.again.remove(&id);
                continue;
            };
            exchanges += 1;
            let found = read_exchange(&record, blobs, MAX_BODY_BYTES);
            bytes += found.bytes;
            if found.left_long_body {
                state.left_unread();
            }
            state.add_read(id, found.values);
            if found.unreadable || record.state == TrafficState::Pending {
                state.again.insert(id);
            } else {
                state.again.remove(&id);
                state.read.insert(id);
            }
        }
        // Every new exchange is read, waits to be read again, or was past the budget.
        state.floor = ids.first().copied().unwrap_or(state.floor).max(state.floor);
        state.read.clear();
        for headers in crate::authz::roles::saved_headers(store)? {
            let values = headers
                .iter()
                .flat_map(|(name, value)| header_secrets(name, value))
                .map(|part| part.to_string())
                .collect();
            state.add(values);
        }
        let jar = store
            .list_session_cookies()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|cookie| !is_csrf_name(&cookie.name) && !is_ordinary_cookie(&cookie.value))
            .map(|cookie| cookie.value)
            .collect();
        state.add(jar);
        Ok(())
    }

    /// Read in full the exchange `id`, which a tool is about to quote.
    ///
    /// # Errors
    /// The workspace cannot be read.
    pub fn learn_shown(
        &self,
        store: &WorkspaceStore,
        blobs: Option<&BlobStore>,
        id: i64,
    ) -> Result<(), String> {
        if self.state().whole.contains(&id) {
            return Ok(());
        }
        if let Some(record) = store.get_traffic_by_id(id).map_err(|e| e.to_string())? {
            let found = read_exchange(&record, blobs, u64::MAX);
            let mut state = self.state();
            state.add(found.values);
            if !found.unreadable && record.state != TrafficState::Pending {
                state.whole.insert(id);
            }
        }
        Ok(())
    }

    /// Read in full every exchange that the answer `text` of a tool names, as JSON: the row
    /// of a list, the evidence of a finding, a send. What the answer says of them is stored
    /// text. An answer that names no exchange, such as an API map, rests on what was learned.
    ///
    /// # Errors
    /// The workspace cannot be read.
    pub fn learn_quoted(
        &self,
        store: &WorkspaceStore,
        blobs: Option<&BlobStore>,
        text: &str,
    ) -> Result<(), String> {
        let Some(start) = text.find(['{', '[']) else {
            return Ok(());
        };
        let mut values = serde_json::Deserializer::from_str(&text[start..]).into_iter::<Value>();
        if let Some(Ok(value)) = values.next() {
            let mut ids = HashSet::new();
            quoted_exchanges(&value, &mut ids);
            for id in ids {
                self.learn_shown(store, blobs, id)?;
            }
        }
        Ok(())
    }

    /// Whether something of History was left unread, the first time it is asked after that.
    #[must_use]
    pub fn take_notice(&self) -> Option<&'static str> {
        let mut state = self.state();
        (state.notice == Some(true)).then(|| {
            state.notice = Some(false);
            "older or very long History was not read for secrets: a secret of no known shape \
             that appears only there is not masked where it is repeated"
        })
    }

    /// A scrubber that knows the workspace's secrets, for masking many texts.
    ///
    /// # Errors
    /// The workspace's secrets cannot be read.
    pub fn masker(
        &self,
        store: &WorkspaceStore,
        blobs: Option<&BlobStore>,
    ) -> Result<ModelVisibleScrubber<'_>, String> {
        self.learn(store, blobs)?;
        let mut scrubber = ModelVisibleScrubber::new(Some(&self.vault));
        self.refresh(&mut scrubber);
        Ok(scrubber)
    }

    /// Give `scrubber` what has been learned by now.
    pub fn refresh(&self, scrubber: &mut ModelVisibleScrubber<'_>) {
        scrubber.know(self.state().secrets.matchers());
    }

    /// `value` with every secret in any of its text masked.
    ///
    /// # Errors
    /// The workspace's secrets cannot be read: then nothing of it may be shown.
    pub fn seal(
        &self,
        store: &WorkspaceStore,
        blobs: Option<&BlobStore>,
        value: &mut Value,
    ) -> Result<(), String> {
        let mut texts = Vec::new();
        strings(value, &mut texts);
        for text in texts {
            self.learn_quoted(store, blobs, text)?;
        }
        seal_value(&self.masker(store, blobs)?, value);
        Ok(())
    }

    /// One text, masked: for what is cut or logged before it is returned.
    #[must_use]
    pub fn text(&self, store: &WorkspaceStore, blobs: Option<&BlobStore>, text: &str) -> String {
        match self.masker(store, blobs) {
            Ok(scrubber) => scrubber.scrub(text),
            Err(_) => "[withheld: the workspace's secrets cannot be read]".to_string(),
        }
    }

    /// Whether the bytes of a blob may be shown as bytes, pages and hex: not when anything in
    /// the whole of it would be masked as text, since no page or hex view can be masked for
    /// certain. `only_http` passes what is no request or response body of History.
    ///
    /// # Errors
    /// The refusal, saying what to use instead.
    pub fn may_show_bytes(
        &self,
        store: &WorkspaceStore,
        blobs: Option<&BlobStore>,
        hash: &str,
        bytes: &[u8],
        only_http: bool,
    ) -> Result<(), String> {
        let exchanges = store
            .traffic_ids_with_blob(hash)
            .map_err(|e| e.to_string())?;
        if only_http && exchanges.is_empty() {
            return Ok(());
        }
        let mut readings = vec![String::from_utf8_lossy(bytes).into_owned()];
        for id in &exchanges {
            self.learn_shown(store, blobs, *id)?;
            let Some(record) = store.get_traffic_by_id(*id).map_err(|e| e.to_string())? else {
                continue;
            };
            for (body, headers) in [
                (&record.request_blob_hash, &record.request_headers_json),
                (&record.response_blob_hash, &record.response_headers_json),
            ] {
                if body.as_deref() != Some(hash) {
                    continue;
                }
                let headers = HeaderList::from_json(headers).unwrap_or_default();
                if let Some(encoding) = headers.get_joined("content-encoding") {
                    let decoded = crate::encoding::decode_body_for_text(Some(&encoding), bytes);
                    readings.push(decoded);
                }
            }
        }
        let scrubber = self.masker(store, blobs)?;
        if readings.iter().all(|text| scrubber.scrub(text) == *text) {
            return Ok(());
        }
        let instead = exchanges.first().map_or_else(
            || "read it where it is shown as text".to_string(),
            |id| {
                format!(
                    "send History id {id} again with repeat_request, whose answer has those \
                     values masked"
                )
            },
        );
        Err(format!(
            "this blob holds a credential or token, and bytes, pages or hex of it would show it, \
             so it cannot be read as binary; {instead}"
        ))
    }
}

/// The secrets one exchange carries, and what reading it took.
#[derive(Default)]
struct Found {
    values: Vec<String>,
    bytes: u64,
    /// A body is longer than was to be read.
    left_long_body: bool,
    /// A body could not be read; another time it may be.
    unreadable: bool,
}

fn read_exchange(record: &TrafficRecord, blobs: Option<&BlobStore>, max_body: u64) -> Found {
    let mut found = Found::default();
    let messages = [
        (&record.request_headers_json, &record.request_blob_hash),
        (&record.response_headers_json, &record.response_blob_hash),
    ]
    .map(|(headers, body)| (HeaderList::from_json(headers).unwrap_or_default(), body));
    // The address and the headers first: of many values the first are kept.
    if let Some((_, query)) = record.path.split_once('?') {
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if !is_csrf_name(&name) && is_secret_in_url(&name, &value) {
                found.values.push(value.into_owned());
            }
        }
    }
    for (headers, _) in &messages {
        for (name, value) in headers {
            if is_credential_header(name) || (is_credential_name(name) && !is_ordinary_value(value))
            {
                let parts = header_secrets(name, value);
                found
                    .values
                    .extend(parts.iter().map(|part| part.to_string()));
            }
        }
    }
    for (headers, body) in &messages {
        if let Some((hash, blobs)) = body.as_deref().zip(blobs) {
            read_body(&mut found, headers, hash, blobs, max_body);
        }
    }
    found
}

/// The values of the body `hash` sent with `headers`: the fields of a form, or of JSON
/// whatever it is called. `max_body` holds for it as stored and as decoded.
fn read_body(
    found: &mut Found,
    headers: &HeaderList,
    hash: &str,
    blobs: &BlobStore,
    max_body: u64,
) {
    let kind = headers
        .get("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ["image/", "video/", "audio/", "font/"]
        .iter()
        .any(|media| kind.starts_with(media))
    {
        return;
    }
    let form = kind.contains("x-www-form-urlencoded");
    let textual =
        form || kind.is_empty() || kind.contains("json") || kind.starts_with("text/plain");
    match blobs.size(hash) {
        Ok(size) if size > max_body => {
            found.left_long_body |= textual;
            return;
        }
        Ok(_) => {}
        Err(_) => {
            found.unreadable = true;
            return;
        }
    }
    let Ok(bytes) = blobs.get(hash) else {
        found.unreadable = true;
        return;
    };
    let limit = usize::try_from(max_body)
        .unwrap_or(usize::MAX)
        .min(DEFAULT_MAX_DECODED_BYTES);
    let encoding = headers.get_joined("content-encoding");
    let decoded = match decode_http_body(encoding.as_deref(), &bytes, limit) {
        Ok(decoded) => decoded.bytes,
        Err(EncodingError::LimitExceeded { .. }) => {
            found.bytes += u64::try_from(limit).unwrap_or(u64::MAX);
            found.left_long_body = true;
            return;
        }
        Err(_) => bytes,
    };
    found.bytes += u64::try_from(decoded.len()).unwrap_or(u64::MAX);
    let text = String::from_utf8_lossy(&decoded);
    if form {
        for (name, value) in url::form_urlencoded::parse(text.as_bytes()) {
            if !is_csrf_name(&name) && is_secret_field(&name) {
                found.values.push(value.into_owned());
            }
        }
    } else if text.trim_start().starts_with(['{', '['])
        && let Ok(json) = serde_json::from_str::<Value>(&text)
    {
        json_secrets(&json, &mut found.values);
    }
}

/// Every string in `value`.
fn strings<'v>(value: &'v Value, out: &mut Vec<&'v str>) {
    match value {
        Value::String(text) => out.push(text),
        Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        Value::Object(map) => map.values().for_each(|item| strings(item, out)),
        _ => {}
    }
}

/// The History ids `value` names: under a `…traffic_id(s)` key, or as the `id` of a row that
/// has a method and a path.
fn quoted_exchanges(value: &Value, out: &mut HashSet<i64>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| quoted_exchanges(item, out)),
        Value::Object(map) => {
            let row = map.contains_key("method") && map.contains_key("path");
            for (name, value) in map {
                if name.ends_with("traffic_id") || name.ends_with("traffic_ids") {
                    out.extend(value.as_i64());
                    out.extend(
                        value
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_i64),
                    );
                } else if row && name == "id" {
                    out.extend(value.as_i64());
                }
                quoted_exchanges(value, out);
            }
        }
        _ => {}
    }
}

fn json_secrets(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| json_secrets(item, out)),
        Value::Object(map) => {
            for (name, value) in map {
                match value.as_str() {
                    Some(text) if !is_csrf_name(name) && is_secret_field(name) => {
                        out.push(text.to_string());
                    }
                    _ => json_secrets(value, out),
                }
            }
        }
        _ => {}
    }
}

fn seal_value(scrubber: &ModelVisibleScrubber<'_>, value: &mut Value) {
    match value {
        Value::String(text) => {
            let clean = scrubber.scrub(text);
            if clean != *text {
                *text = clean;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| seal_value(scrubber, item)),
        Value::Object(map) => map.values_mut().for_each(|item| seal_value(scrubber, item)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::{TrafficScheme, TrafficTool};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Workspace {
        store: WorkspaceStore,
        blobs: BlobStore,
        _dir: tempfile::TempDir,
    }

    impl Workspace {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let dir = tempfile::tempdir()?;
            Ok(Self {
                store: WorkspaceStore::open_in_memory()?,
                blobs: BlobStore::open(dir.path().join("blobs"))?,
                _dir: dir,
            })
        }

        fn record(
            &self,
            body: &[u8],
            encoding: Option<&str>,
            state: TrafficState,
        ) -> Result<i64, Box<dyn std::error::Error>> {
            let mut headers = HeaderList::new();
            headers.push("content-type", "application/json");
            if let Some(encoding) = encoding {
                headers.push("content-encoding", encoding);
            }
            let hash = self.blobs.put(body, &domain::blobs::pin())?;
            Ok(self.store.record_traffic(&TrafficRecord {
                request_body_missing: false,
                id: 0,
                timestamp_ms: 1,
                method: "GET".into(),
                host: "app.example.test".into(),
                path: "/a".into(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: Some(hash),
                request_headers_json: "[]".into(),
                response_headers_json: headers.to_json(),
                scheme: TrafficScheme::Https,
                tool: TrafficTool::Proxy,
                http_version: String::new(),
                state,
                state_reason: String::new(),
            })?)
        }

        fn session(&self, value: &str) -> Result<i64, Box<dyn std::error::Error>> {
            let body = format!(r#"{{"sessionId":"{value}"}}"#);
            self.record(body.as_bytes(), None, TrafficState::Complete)
        }

        fn masked(&self, view: &ModelView, secret: &str) -> bool {
            !view
                .text(
                    &self.store,
                    Some(&self.blobs),
                    &format!("see {secret} there"),
                )
                .contains(secret)
        }
    }

    fn tokens(page: usize, count: usize) -> String {
        let tokens: Vec<String> = (0..count)
            .map(|i| format!(r#"{{"token":"page{page:04}value{i:05}"}}"#))
            .collect();
        format!("[{}]", tokens.join(","))
    }

    /// One page gives a bounded number of values, and the bound on the whole of them holds
    /// for what History had at the first read only.
    #[test]
    fn a_page_of_tokens_does_not_stop_later_secrets_being_learned() -> TestResult {
        let ws = Workspace::new()?;
        let view = ModelView::keyed([1; 32]);
        ws.record(tokens(0, 150).as_bytes(), None, TrafficState::Complete)?;
        assert!(ws.masked(&view, "page0000value00099"));
        assert!(!ws.masked(&view, "page0000value00100"));
        assert!(view.take_notice().is_some());

        let ws = Workspace::new()?;
        let view = ModelView::keyed([1; 32]);
        for page in 0..=MAX_VALUES / MAX_VALUES_PER_EXCHANGE {
            let body = tokens(page, MAX_VALUES_PER_EXCHANGE);
            ws.record(body.as_bytes(), None, TrafficState::Complete)?;
        }
        view.learn(&ws.store, Some(&ws.blobs))?;
        ws.session("recordedAfter9Qm2Lx")?;
        assert!(ws.masked(&view, "recordedAfter9Qm2Lx"));
        Ok(())
    }

    #[test]
    fn the_size_limit_holds_for_the_decoded_body() -> TestResult {
        use std::io::Write as _;
        let ws = Workspace::new()?;
        let body = format!(
            r#"{{"sessionId":"insideTheBomb9Qm2","pad":"{}"}}"#,
            "a".repeat(usize::try_from(MAX_BODY_BYTES)?)
        );
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gzip.write_all(body.as_bytes())?;
        let id = ws.record(&gzip.finish()?, Some("gzip"), TrafficState::Complete)?;
        let view = ModelView::keyed([1; 32]);
        assert!(!ws.masked(&view, "insideTheBomb9Qm2"));
        assert!(view.take_notice().is_some());
        // A tool that quotes the exchange reads all of it.
        view.learn_shown(&ws.store, Some(&ws.blobs), id)?;
        assert!(ws.masked(&view, "insideTheBomb9Qm2"));
        Ok(())
    }

    /// An answer that names an exchange reads it first, however long it is.
    #[test]
    fn what_an_answer_quotes_is_learned_before_it_is_shown() -> TestResult {
        let ws = Workspace::new()?;
        let body = format!(
            r#"{{"sessionId":"quotedLater9Qm2Lx","pad":"{}"}}"#,
            "a".repeat(usize::try_from(MAX_BODY_BYTES)?)
        );
        let id = ws.record(body.as_bytes(), None, TrafficState::Complete)?;
        let view = ModelView::keyed([1; 32]);
        let finding = serde_json::json!({ "findings": [
            { "traffic_id": id, "summary": "the id quotedLater9Qm2Lx is reused" }
        ] });
        // As a tool answers: JSON as the text of a result.
        let mut answer = serde_json::json!({ "content": [ { "text": finding.to_string() } ] });
        view.seal(&ws.store, Some(&ws.blobs), &mut answer)?;
        assert!(
            !answer.to_string().contains("quotedLater9Qm2Lx"),
            "{answer}"
        );
        Ok(())
    }

    /// Exchanges still waiting for their answer do not keep new ones from being read.
    #[test]
    fn exchanges_read_again_do_not_use_up_the_budget_of_new_ones() -> TestResult {
        let ws = Workspace::new()?;
        for _ in 0..MAX_EXCHANGES {
            ws.record(b"{}", None, TrafficState::Pending)?;
        }
        let view = ModelView::keyed([1; 32]);
        view.learn(&ws.store, Some(&ws.blobs))?;
        ws.session("afterThePending9Qm2")?;
        assert!(ws.masked(&view, "afterThePending9Qm2"));
        Ok(())
    }
}

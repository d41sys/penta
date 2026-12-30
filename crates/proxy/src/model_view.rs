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
    BlobStore, HeaderList, SearchProbe, StoreError, TrafficRecord, TrafficSearchHit, TrafficState,
    WorkspaceStore, is_credential_header, is_csrf_name, is_ordinary_value,
};
use protect::{
    AgentVaultBroker, KnownSecrets, ModelVisibleScrubber, header_secrets, is_ordinary_cookie,
};
use serde_json::Value;

use crate::credential_names::{is_credential_name, is_secret_field, is_secret_in_url};
use crate::encoding::{
    DEFAULT_MAX_DECODED_BYTES, EncodingError, decode_body_for_text, decode_http_body,
};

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

/// Why [`ModelView::search_traffic`] shows nothing.
#[derive(Debug)]
pub enum SearchError {
    /// The search itself failed.
    Search(StoreError),
    /// An exchange it found could not be read for secrets, so none may be shown.
    Read(String),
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

    /// The exchanges whose URL, headers or bodies hold `query`, as an agent may read them: each
    /// read for secrets first, masked, and with an excerpt cut from the masked text.
    /// `scrubber` is left knowing what was learned.
    ///
    /// # Errors
    /// [`SearchError`].
    pub fn search_traffic(
        &self,
        store: &WorkspaceStore,
        blobs: Option<&BlobStore>,
        query: &str,
        limit: usize,
        scrubber: &mut ModelVisibleScrubber<'_>,
    ) -> Result<Vec<TrafficSearchHit>, SearchError> {
        let matches = store
            .search_traffic_fts(query, SEARCH_MATCHES_READ)
            .map_err(SearchError::Search)?;
        // A hit that stands only in what is masked is left out, or asking for a word would
        // tell whether it is a password. `limit` counts what is left.
        let probe = SearchProbe::new(query).map_err(SearchError::Search)?;
        let mask = |hit, scrubber: &mut ModelVisibleScrubber<'_>| {
            model_visible_hit(hit, query, &probe, blobs, scrubber).map_err(SearchError::Search)
        };
        let mut rest = matches.into_iter();
        let (mut found, mut shown, mut batches) = (Vec::new(), Vec::new(), 0_usize);
        while shown.len() < limit {
            let batch: Vec<_> = rest.by_ref().take(limit - shown.len()).collect();
            if batch.is_empty() {
                break;
            }
            batches += 1;
            for hit in &batch {
                self.learn_shown(store, blobs, hit.record.id)
                    .map_err(SearchError::Read)?;
            }
            self.refresh(scrubber);
            for hit in batch {
                if let Some(masked) = mask(hit.clone(), scrubber)? {
                    found.push(hit);
                    shown.push(masked);
                }
            }
        }
        // A later batch may have taught a secret that an earlier hit repeats.
        if batches > 1 {
            shown.clear();
            for hit in found {
                shown.extend(mask(hit, scrubber)?);
            }
        }
        Ok(shown)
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

/// The longest stretch of a stored body a search excerpt is cut from.
/// The matches one search reads at most: each is read whole to be masked, so a word that is
/// masked in most of History must not read all of it.
const SEARCH_MATCHES_READ: usize = 1000;
const EXCERPT_BODY_CHARS: usize = 192 * 1024;
const EXCERPT_CONTEXT_CHARS: usize = 120;

/// A search hit as the model may read it: credential headers masked, everything else scrubbed,
/// and the excerpt cut from the scrubbed exchange instead of the store's index of the raw one.
/// `None` when the search does not find it in what is left.
fn model_visible_hit(
    mut hit: TrafficSearchHit,
    query: &str,
    probe: &SearchProbe,
    blobs: Option<&BlobStore>,
    scrubber: &mut ModelVisibleScrubber<'_>,
) -> Result<Option<TrafficSearchHit>, StoreError> {
    hit.record.hide_login_step();
    let request = HeaderList::from_json(&hit.record.request_headers_json).unwrap_or_default();
    let response = HeaderList::from_json(&hit.record.response_headers_json).unwrap_or_default();
    scrubber.learn_headers(&request);
    scrubber.learn_headers(&response);
    let body = |hash: &Option<String>, headers: &HeaderList| {
        let bytes = blobs
            .zip(hash.as_deref())
            .and_then(|(b, h)| b.get(h).ok())?;
        let text = decode_body_for_text(headers.get_joined("content-encoding").as_deref(), &bytes);
        Some(scrubber.scrub(&text))
    };
    let request_body = body(&hit.record.request_blob_hash, &request);
    let response_body = body(&hit.record.response_blob_hash, &response);
    let request = scrubber.scrub_headers(&request);
    let response = scrubber.scrub_headers(&response);
    hit.record.path = scrubber.scrub(&hit.record.path);
    hit.record.request_headers_json = request.to_json();
    hit.record.response_headers_json = response.to_json();
    let parts = [
        Some(hit.record.path.as_str()),
        Some(hit.record.request_headers_json.as_str()),
        request_body.as_deref(),
        Some(hit.record.response_headers_json.as_str()),
        response_body.as_deref(),
    ];
    let mut shown = format!("{} {}", hit.record.method, hit.record.host);
    for part in parts.iter().flatten() {
        shown.push_str(MASK_BREAK);
        push_unmasked(&mut shown, part);
    }
    if !probe.finds(&shown)? {
        return Ok(None);
    }
    let parts = parts.map(|part| part.map(|text| cut(text, EXCERPT_BODY_CHARS)));
    hit.matched_excerpt = excerpt(&parts, query);
    Ok(Some(hit))
}

/// A word no search has, so that no phrase is found across it.
const MASK_BREAK: &str = " \u{e000} ";

/// `text` without the words that stand for what was masked.
fn push_unmasked(into: &mut String, mut text: &str) {
    while let Some(at) = text.find("[REDACTED") {
        into.push_str(&text[..at]);
        into.push_str(MASK_BREAK);
        text = &text[at..];
        text = &text[text.find(']').map_or(text.len(), |end| end + 1)..];
    }
    // A secret header name is replaced without brackets.
    into.push_str(&text.replace("REDACTED_VAULT_SECRET", MASK_BREAK));
}

fn cut(text: &str, chars: usize) -> &str {
    text.char_indices()
        .nth(chars)
        .map_or(text, |(end, _)| &text[..end])
}

/// The text around the first term of the full-text `query` found in `parts`; "" when none is.
fn excerpt(parts: &[Option<&str>], query: &str) -> String {
    parts
        .iter()
        .flatten()
        .find_map(|part| Some(&part[first_term(part, query)?..]))
        .map(|text| text.chars().take(2 * EXCERPT_CONTEXT_CHARS).collect())
        .unwrap_or_default()
}

/// Where an excerpt of `text` starts: a little before the first term of `query` in it.
#[must_use]
pub fn first_term(text: &str, query: &str) -> Option<usize> {
    // ASCII lowering keeps byte offsets, so a position in `lower` is one in `text`.
    let lower = text.to_ascii_lowercase();
    let at = query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2 && !matches!(*t, "AND" | "OR" | "NOT" | "NEAR"))
        .filter_map(|term| lower.find(&term.to_ascii_lowercase()))
        .min()?;
    Some(
        text[..at]
            .char_indices()
            .rev()
            .nth(EXCERPT_CONTEXT_CHARS - 1)
            .map_or(0, |(i, _)| i),
    )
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

    /// Guessing a password must get the answer a word that is nowhere gets.
    #[test]
    fn a_search_does_not_tell_whether_a_word_is_masked() -> TestResult {
        let ws = Workspace::new()?;
        let body = r#"{"user":"mallory","password":"hunter2zebra","note":"café lighthouse"}"#;
        let id = ws.record(body.as_bytes(), None, TrafficState::Complete)?;
        let record = ws.store.get_traffic_by_id(id)?.ok_or("recorded")?;
        ws.store.record_traffic_timed(&record, "", body, None)?;
        let view = ModelView::keyed([1; 32]);
        let found = |query: &str| -> Result<usize, Box<dyn std::error::Error>> {
            let mut scrubber = ModelVisibleScrubber::new(None);
            let blobs = Some(&ws.blobs);
            let hits = view.search_traffic(&ws.store, blobs, query, 10, &mut scrubber);
            Ok(hits.map_err(|_| "the search failed")?.len())
        };
        assert_eq!(found("zzznothing")?, 0);
        for masked in [
            "hunter2zebra",
            "password hunter2zebra",
            r#"password":"hunter2zebra"#,
        ] {
            assert_eq!(found(masked)?, 0, "{masked}");
        }
        // What is shown is found as before, words of it in any order and without accents.
        for visible in ["mallory", "lighthouse mallory", "password", "cafe"] {
            assert!(found(visible)? > 0, "{visible}");
        }
        Ok(())
    }

    /// A hit that is left out must not take the place of one that is shown.
    #[test]
    fn a_search_limit_counts_the_hits_that_are_shown() -> TestResult {
        let ws = Workspace::new()?;
        let note = format!(r#"{{"note":"{} 4821"}}"#, "a long note ".repeat(200));
        for (path, body) in [
            ("/canary", note.as_str()),
            ("/login", r#"{"password":"4821"}"#),
        ] {
            let id = ws.record(body.as_bytes(), None, TrafficState::Complete)?;
            let mut record = ws.store.get_traffic_by_id(id)?.ok_or("recorded")?;
            record.path = path.into();
            record.id = 0;
            ws.store.record_traffic_timed(&record, "", body, None)?;
        }
        // The masked one ranks first, being short.
        assert_eq!(
            ws.store.search_traffic_fts("4821", 1)?[0].record.path,
            "/login"
        );
        let view = ModelView::keyed([1; 32]);
        let mut scrubber = ModelVisibleScrubber::new(None);
        let hits = view
            .search_traffic(&ws.store, Some(&ws.blobs), "4821", 1, &mut scrubber)
            .map_err(|_| "the search failed")?;
        let paths: Vec<_> = hits.iter().map(|h| h.record.path.as_str()).collect();
        assert_eq!(paths, ["/canary"]);
        Ok(())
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

    #[test]
    fn a_search_excerpt_is_cut_after_its_bodies_are_scrubbed()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-excerpt-{}", std::process::id()));
        let blobs = BlobStore::open(&dir)?;
        let token = "Zq7".repeat(700);
        // Scrubbing shrinks the echoes before the marker, so the token that straddles the
        // end of the window moves up to where the excerpt is.
        let mut body = format!("{token}\n").repeat(124);
        let window = EXCERPT_BODY_CHARS + 64 * 1024;
        body.push_str(&" ".repeat(window - 600 - body.len()));
        body.push_str(&format!("tailmark {token}"));
        let pin = domain::blobs::pin();
        let mut request = HeaderList::new();
        request.push("Cookie", format!("sid={token}"));
        let hit = TrafficSearchHit {
            record: domain::TrafficRecord {
                request_body_missing: false,
                id: 1,
                timestamp_ms: 1,
                method: "GET".into(),
                host: "127.0.0.1:1".into(),
                path: "/long".into(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: Some(blobs.put(body.as_bytes(), &pin)?),
                request_headers_json: request.to_json(),
                response_headers_json: "{}".into(),
                scheme: domain::TrafficScheme::Http,
                tool: domain::TrafficTool::Proxy,
                http_version: String::new(),
                state: domain::TrafficState::Complete,
                state_reason: String::new(),
            },
            matched_excerpt: String::new(),
        };
        let shown = model_visible_hit(
            hit,
            "tailmark",
            &SearchProbe::new("tailmark")?,
            Some(&blobs),
            &mut ModelVisibleScrubber::new(None),
        )?
        .ok_or("not found")?;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(shown.matched_excerpt.contains("tailmark"), "{shown:?}");
        assert!(
            !shown.matched_excerpt.contains("Zq7Zq7"),
            "{}",
            shown.matched_excerpt
        );
        Ok(())
    }
}

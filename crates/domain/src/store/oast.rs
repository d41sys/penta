//! Callbacks, the payloads handed out to cause them, and the requests that carried each payload.
//!
//! A payload id is random and made here, so a callback that names one was caused by whoever got
//! it. Every request written to History is searched for the ids handed out: who sent a payload,
//! and when, is known however late the callback comes.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{Connection, OptionalExtension, Statement, named_params, params};

use super::{
    OastCallbackRecord, StoreError, TrafficRecord, TrafficTool, WorkspaceStore, clamp_query_limit,
};

pub(super) const MIGRATION_0046_NAME: &str = "0046_oast_payloads";
/// The identifiers the Collaborator pane kept in one key-value entry become payloads;
/// [`tie_callbacks`] ties the callbacks that named one to it. The payload with no id counts the
/// callbacks that name none that was handed out.
pub(super) const MIGRATION_0046_SQL: &str = r#"
CREATE TABLE oast_payloads (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL,
    server TEXT NOT NULL DEFAULT '',
    run TEXT NOT NULL DEFAULT '',
    probe_json TEXT NOT NULL DEFAULT '',
    settled INTEGER NOT NULL DEFAULT 0,
    dropped INTEGER NOT NULL DEFAULT 0,
    dropped_cleared INTEGER NOT NULL DEFAULT 0,
    dropped_at_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_oast_payloads_dropped ON oast_payloads(dropped, dropped_cleared)
    WHERE dropped > dropped_cleared;
CREATE INDEX idx_oast_payloads_run ON oast_payloads(run) WHERE run <> '';
CREATE TABLE oast_attempts (
    payload_id TEXT NOT NULL REFERENCES oast_payloads(id) ON DELETE CASCADE,
    traffic_id INTEGER NOT NULL REFERENCES traffic_exchanges(id) ON DELETE CASCADE,
    PRIMARY KEY (payload_id, traffic_id)
) WITHOUT ROWID;
CREATE INDEX idx_oast_attempts_traffic ON oast_attempts(traffic_id);
ALTER TABLE oast_callbacks ADD COLUMN payload_id TEXT NOT NULL DEFAULT '';
ALTER TABLE oast_callbacks ADD COLUMN caused INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oast_callbacks ADD COLUMN seen_key TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_oast_callbacks_payload ON oast_callbacks(payload_id, caused, timestamp_ms);
CREATE INDEX idx_oast_callbacks_kept ON oast_callbacks(payload_id, caused, id);
CREATE UNIQUE INDEX idx_oast_callbacks_seen ON oast_callbacks(seen_key) WHERE seen_key <> '';
INSERT OR IGNORE INTO oast_payloads (id, created_at_ms)
    SELECT lower(id), at FROM (
        SELECT CASE WHEN item.type = 'object'
                    THEN json_extract(item.value, '$.identifier') END AS id,
               CASE WHEN item.type = 'object'
                    THEN json_extract(item.value, '$.created_at_ms') END AS at,
               item.key AS place
        FROM workspace_kv AS kv,
             json_each(CASE WHEN json_valid(kv.value) THEN kv.value ELSE '[]' END) AS item
        WHERE kv.key = 'collaborator_identifiers'
    )
    WHERE typeof(id) = 'text' AND length(id) >= 20 AND typeof(at) = 'integer'
    ORDER BY place;
DELETE FROM workspace_kv WHERE key = 'collaborator_identifiers';
INSERT INTO oast_payloads (id, created_at_ms) VALUES ('', 0);
"#;

/// The data step of migration 0046. One pass over the callbacks, however many payloads there are.
pub(super) fn tie_callbacks(tx: &Connection) -> Result<(), StoreError> {
    let mut known = KnownIds::default();
    known.refresh(tx)?;
    if known.heads.is_empty() {
        return Ok(());
    }
    let mut ties = Vec::new();
    {
        let mut handed_out = tx.prepare("SELECT 1 FROM oast_payloads WHERE id = ?1")?;
        let mut callbacks =
            tx.prepare("SELECT id, token, path, headers_json, body_preview FROM oast_callbacks")?;
        let mut rows = callbacks.query([])?;
        while let Some(row) = rows.next()? {
            let (token, path) = (lossy(row, 1)?, lossy(row, 2)?);
            let (headers, body) = (lossy(row, 3)?, lossy(row, 4)?);
            let texts = [&*token, &*path, &*headers, &*body];
            if let Some(id) = payload_in(&known, texts, &mut handed_out)? {
                let caused = is_caused(&id, &token, &path);
                ties.push((row.get::<_, i64>(0)?, id, caused));
            }
        }
    }
    let mut tie =
        tx.prepare("UPDATE oast_callbacks SET payload_id = ?2, caused = ?3 WHERE id = ?1")?;
    for (callback, id, caused) in ties {
        tie.execute(params![callback, id, caused])?;
    }
    Ok(())
}

/// The first payload any of `texts` names; `handed_out` finds one by its id.
fn payload_in(
    known: &KnownIds,
    texts: [&str; 4],
    handed_out: &mut Statement<'_>,
) -> rusqlite::Result<Option<String>> {
    let mut found = Vec::new();
    for text in texts {
        known.candidates(text, &mut found);
    }
    for id in found {
        if handed_out.exists([&id])? {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Whether the payload `id` caused a callback. One that only repeats the id in what it says
/// proves nothing.
fn is_caused(id: &str, token: &str, path: &str) -> bool {
    [token, path]
        .iter()
        .any(|text| text.to_ascii_lowercase().contains(id))
}

/// Callbacks kept of one payload, the first ones since the person last cleared the list: as many
/// that it caused, and as many that only repeat its id. Whoever has a payload can call it
/// without end. Those that name no payload share one such number.
pub const MAX_OAST_KEPT: usize = 200;
/// A payload that is called again and again is told of once in this time.
const TOLD_FOR_MS: i64 = 60 * 60 * 1000;
/// What the person set in Collaborator. Callbacks up to its `cleared_through_id` are cleared
/// from the list, and not deleted; [`WorkspaceStore::oast_cleared_through`] reads it.
pub const COLLABORATOR_SETTINGS_KEY: &str = "collaborator_settings";

/// The id up to which callbacks are cleared. One past every callback, as somebody else's workspace
/// may hold, clears nothing: no callback after it would ever count.
fn cleared_through(conn: &Connection) -> rusqlite::Result<i64> {
    let id = conn
        .prepare_cached(
            "SELECT CASE WHEN json_valid(value)
                         THEN CAST(json_extract(value, '$.cleared_through_id') AS INTEGER) END
             FROM workspace_kv WHERE key = ?1",
        )?
        .query_row([COLLABORATOR_SETTINGS_KEY], |row| {
            row.get::<_, Option<i64>>(0)
        })
        .optional()?;
    let id = id.flatten().unwrap_or_default();
    let newest: i64 = conn
        .prepare_cached("SELECT COALESCE(MAX(id), 0) FROM oast_callbacks")?
        .query_row([], |row| row.get(0))?;
    Ok(if id > newest { 0 } else { id })
}

/// When the payload `id` was last called, as far as it is written down; `None` when its row is
/// gone.
fn last_called(conn: &Connection, id: &str) -> rusqlite::Result<Option<i64>> {
    conn.prepare_cached(
        "SELECT MAX(dropped_at_ms,
             COALESCE((SELECT MAX(timestamp_ms) FROM oast_callbacks
                       WHERE payload_id = ?1 AND caused = 0), 0),
             COALESCE((SELECT MAX(timestamp_ms) FROM oast_callbacks
                       WHERE payload_id = ?1 AND caused = 1), 0))
         FROM oast_payloads WHERE id = ?1",
    )?
    .query_row([id], |row| row.get(0))
    .optional()
}

/// How long an id of this computer's own listeners is.
pub const OAST_ID_LEN: usize = 20;
/// How long an id of a callback server is: the session's part, then the payload's own.
pub const OAST_SERVER_ID_LEN: usize = 33;

/// The ids handed out so far, by their first [`OAST_ID_LEN`] bytes: what tells a request with a
/// payload in it from every other one without asking the database.
#[derive(Debug, Default)]
pub(super) struct KnownIds {
    through: i64,
    heads: HashSet<[u8; OAST_ID_LEN]>,
}

impl KnownIds {
    /// Take in what was handed out since, by this process or another.
    fn refresh(&mut self, conn: &Connection) -> rusqlite::Result<()> {
        let mut newer =
            conn.prepare_cached("SELECT seq, id FROM oast_payloads WHERE seq > ?1 ORDER BY seq")?;
        let mut rows = newer.query([self.through])?;
        while let Some(row) = rows.next()? {
            self.through = row.get(0)?;
            let id: String = row.get(1)?;
            if let Some(head) = id.as_bytes().first_chunk() {
                self.heads.insert(*head);
            }
        }
        Ok(())
    }

    /// Every place in `text` an id may start at, as the ids it may be. Case does not count: a
    /// resolver may change it.
    fn candidates(&self, text: &str, found: &mut Vec<String>) {
        if self.heads.is_empty() {
            return;
        }
        for word in text
            .as_bytes()
            .split(|b| !b.is_ascii_alphanumeric())
            .filter(|word| word.len() >= OAST_ID_LEN)
        {
            for at in 0..=word.len() - OAST_ID_LEN {
                let Some(head) = word[at..].first_chunk::<OAST_ID_LEN>() else {
                    break;
                };
                if !self.heads.contains(&head.map(|b| b.to_ascii_lowercase())) {
                    continue;
                }
                for len in [OAST_SERVER_ID_LEN, OAST_ID_LEN] {
                    if let Some(id) = word.get(at..at + len) {
                        let id = String::from_utf8_lossy(id).to_ascii_lowercase();
                        if !found.contains(&id) {
                            found.push(id);
                        }
                    }
                }
            }
        }
    }
}

/// A payload handed out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OastPayload {
    pub id: String,
    pub created_at_ms: i64,
    /// The callback server its callbacks come to; empty for this computer's own listeners.
    pub server: String,
    /// The scan that made it; empty for one a person asked for.
    pub run: String,
    /// What the scan tests with it, in the scan's own words.
    pub probe_json: String,
    /// A scan made what there is to make of its callbacks.
    pub settled: bool,
}

/// A request that carried a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OastAttempt {
    pub payload_id: String,
    pub traffic_id: i64,
    pub tool: TrafficTool,
    /// When it was sent: History has when its answer was in.
    pub sent_ms: i64,
    pub method: String,
    pub host: String,
    pub path: String,
}

/// What became of a callback that was to be written down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OastWritten {
    /// It was, with this id.
    New(i64),
    /// It was before.
    Repeat,
    /// [`MAX_OAST_KEPT`] of its payload are kept already: it is counted.
    Dropped {
        /// The count was written down with it, which it is not each time.
        noted: bool,
        /// Nobody had called the payload for so long that the person is to hear of it.
        after_quiet: bool,
    },
}

impl OastWritten {
    #[must_use]
    pub const fn id(self) -> Option<i64> {
        match self {
            Self::New(id) => Some(id),
            Self::Repeat | Self::Dropped { .. } => None,
        }
    }
}

/// How often a payload was called.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OastCount {
    /// The callbacks that are kept.
    pub kept: u64,
    /// Those after them, which are only counted.
    pub dropped: u64,
    /// The ones of `dropped` since the person last cleared the list.
    pub dropped_since_clear: u64,
    /// When the last of either came.
    pub last_ms: Option<i64>,
}

/// The callbacks to one payload that were counted and not kept since the workspace was opened.
#[derive(Debug, Default)]
pub(super) struct Dropped {
    written: i64,
    unwritten: i64,
    last_ms: i64,
}

impl Dropped {
    /// Whether the count is to be written down now: at first, then each time it grew by an
    /// eighth. A flood costs few writes, and a crash little of the count.
    const fn is_due(&self) -> bool {
        self.unwritten > self.written / 8
    }

    fn write(&self, conn: &Connection, id: &str) -> rusqlite::Result<usize> {
        conn.prepare_cached(
            "UPDATE oast_payloads
             SET dropped = dropped + ?2, dropped_at_ms = MAX(dropped_at_ms, ?3) WHERE id = ?1",
        )?
        .execute(params![id, self.unwritten, self.last_ms])
    }

    const fn is_written(&mut self) {
        self.written += self.unwritten;
        self.unwritten = 0;
    }
}

/// By payload.
pub(super) type Drops = Arc<Mutex<HashMap<String, Dropped>>>;

/// A callback and the payload that caused it; `None` when it names none that was handed out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OastHit {
    pub callback: OastCallbackRecord,
    pub payload_id: Option<String>,
}

const CALLBACK_COLUMNS: &str = "id, token, label, method, path, headers_json, body_preview, \
                                remote_addr, timestamp_ms";

/// The text of a callback's column. What the caller sent need not be UTF-8, and one such row must
/// not keep the others from being read.
fn lossy<'r>(row: &'r rusqlite::Row<'_>, at: usize) -> rusqlite::Result<Cow<'r, str>> {
    Ok(String::from_utf8_lossy(row.get_ref(at)?.as_bytes()?))
}

fn callback_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<OastCallbackRecord> {
    Ok(OastCallbackRecord {
        id: row.get(0)?,
        token: lossy(row, 1)?.into_owned(),
        label: lossy(row, 2)?.into_owned(),
        method: lossy(row, 3)?.into_owned(),
        path: lossy(row, 4)?.into_owned(),
        headers_json: lossy(row, 5)?.into_owned(),
        body_preview: lossy(row, 6)?.into_owned(),
        remote_addr: lossy(row, 7)?.into_owned(),
        timestamp_ms: row.get(8)?,
    })
}

const PAYLOAD_COLUMNS: &str = "id, created_at_ms, server, run, probe_json, settled";

fn payload_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<OastPayload> {
    Ok(OastPayload {
        id: row.get(0)?,
        created_at_ms: row.get(1)?,
        server: row.get(2)?,
        run: row.get(3)?,
        probe_json: row.get(4)?,
        settled: row.get(5)?,
    })
}

/// Note the payloads the request of row `traffic_id` carries.
pub(super) fn link_payloads(
    tx: &Connection,
    known: &Mutex<KnownIds>,
    traffic_id: i64,
    record: &TrafficRecord,
    request_headers: &str,
    request_body: &str,
) -> rusqlite::Result<()> {
    let mut found = Vec::new();
    {
        let mut known = known.lock().unwrap_or_else(PoisonError::into_inner);
        known.refresh(tx)?;
        for text in [&record.host, &record.path, request_headers, request_body] {
            known.candidates(text, &mut found);
        }
    }
    for id in found {
        tx.execute(
            "INSERT OR IGNORE INTO oast_attempts (payload_id, traffic_id)
             SELECT id, ?2 FROM oast_payloads WHERE id = ?1",
            params![id, traffic_id],
        )?;
    }
    Ok(())
}

/// The scans under way that wait for their callbacks, by the name of their run.
pub(super) type Runs = Arc<Mutex<BTreeSet<String>>>;

/// Callbacks to this computer that were lost since the workspace was opened.
#[derive(Debug, Default)]
pub(super) struct Misses {
    count: AtomicU64,
    /// The last one was missed.
    missing: AtomicBool,
}

/// A scan under way that makes the issues of its callbacks itself, until this is dropped.
#[derive(Debug)]
#[must_use]
pub struct OastRun {
    runs: Runs,
    name: String,
}

impl Drop for OastRun {
    fn drop(&mut self) {
        self.runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.name);
    }
}

/// Forget the payloads scans made for the requests in `temp.doomed_traffic`, and those no
/// request is left of: what is kept of them names the target. A scan under way may be about to
/// send one of its own.
pub(super) fn purge_payloads(tx: &Connection, runs: &Runs) -> Result<(), StoreError> {
    let under_way = {
        let runs = runs.lock().unwrap_or_else(PoisonError::into_inner);
        serde_json::to_string(&*runs)?
    };
    tx.execute(
        "DELETE FROM oast_payloads WHERE run <> '' AND (
             id IN (SELECT payload_id FROM oast_attempts
                    WHERE traffic_id IN (SELECT id FROM temp.doomed_traffic))
             OR (NOT EXISTS (SELECT 1 FROM oast_attempts AS a WHERE a.payload_id = oast_payloads.id)
                 AND run NOT IN (SELECT value FROM json_each(?1))))",
        [under_way],
    )?;
    Ok(())
}

impl WorkspaceStore {
    /// A scan begins that makes the issues of its callbacks itself.
    pub fn begin_oast_run(&self, name: String) -> OastRun {
        self.oast_runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.clone());
        OastRun {
            runs: Arc::clone(&self.oast_runs),
            name,
        }
    }

    #[must_use]
    pub fn is_oast_run_under_way(&self, name: &str) -> bool {
        self.oast_runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(name)
    }

    /// Whether any scan waits for callbacks.
    #[must_use]
    pub fn any_oast_run_under_way(&self) -> bool {
        !self
            .oast_runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Whether a callback to this computer could be written down. `true` when it is the first in
    /// a row that could not.
    pub fn note_oast_callback(&self, written: bool) -> bool {
        if !written {
            self.oast_misses.count.fetch_add(1, Ordering::SeqCst);
        }
        !self.oast_misses.missing.swap(!written, Ordering::SeqCst) && !written
    }

    /// A callback to this computer was turned away, and what it was is not known.
    pub fn miss_oast_callback(&self) {
        self.oast_misses.count.fetch_add(1, Ordering::SeqCst);
    }

    /// Callbacks to this computer that could not be written down, or were turned away, since the
    /// workspace was opened.
    #[must_use]
    pub fn missed_oast_callbacks(&self) -> u64 {
        self.oast_misses.count.load(Ordering::SeqCst)
    }

    /// Write down payloads before they are handed out or sent.
    pub fn add_oast_payloads(&self, payloads: &[OastPayload]) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn.transaction()?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO oast_payloads (id, created_at_ms, server, run, probe_json, settled)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for payload in payloads {
                insert.execute(params![
                    payload.id,
                    payload.created_at_ms,
                    payload.server,
                    payload.run,
                    payload.probe_json,
                    payload.settled,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The payload with `id`, when it was handed out.
    pub fn oast_payload(&self, id: &str) -> Result<Option<OastPayload>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(conn
            .query_row(
                &format!("SELECT {PAYLOAD_COLUMNS} FROM oast_payloads WHERE id = ?1 AND id <> ''"),
                [id.to_ascii_lowercase()],
                payload_of,
            )
            .optional()?)
    }

    /// The payloads a person asked for, newest first.
    pub fn list_oast_payloads(&self, limit: usize) -> Result<Vec<OastPayload>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {PAYLOAD_COLUMNS} FROM oast_payloads WHERE run = '' AND id <> ''
             ORDER BY seq DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map([clamp_query_limit(limit)], payload_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The payloads of scans that were called back and that nothing was made of yet.
    pub fn unsettled_oast_payloads(&self) -> Result<Vec<OastPayload>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {PAYLOAD_COLUMNS} FROM oast_payloads
             WHERE run <> '' AND settled = 0
               AND id IN (SELECT payload_id FROM oast_callbacks WHERE payload_id <> '')
             ORDER BY seq"
        ))?;
        let rows = stmt.query_map([], payload_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// What there is to make of the payload's callbacks was made. `false` when it was before:
    /// the one who gets `true` makes it.
    pub fn settle_oast_payload(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = conn.execute(
            "UPDATE oast_payloads SET settled = 1 WHERE id = ?1 AND settled = 0",
            [id],
        )?;
        Ok(changed > 0)
    }

    /// Forget the payloads a person asked for: a callback to one is unknown from here on.
    pub fn forget_oast_payloads(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute("DELETE FROM oast_payloads WHERE run = '' AND id <> ''", [])?;
        let kept: HashSet<String> = conn
            .prepare("SELECT id FROM oast_payloads")?
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        self.oast_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|id, _| kept.contains(id));
        Ok(())
    }

    /// Say that the exchange `traffic_id` carried the payload `id`, for one that hides it from
    /// the search of what is written to History (encoded, say).
    pub fn link_oast_attempt(&self, id: &str, traffic_id: i64) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "INSERT OR IGNORE INTO oast_attempts (payload_id, traffic_id)
             SELECT p.id, t.id FROM oast_payloads AS p, traffic_exchanges AS t
             WHERE p.id = ?1 AND t.id = ?2",
            params![id, traffic_id],
        )?;
        Ok(())
    }

    /// The requests that carried any of the payloads `ids`, newest first.
    pub fn oast_attempts(&self, ids: &[&str]) -> Result<Vec<OastAttempt>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT a.payload_id, t.id, t.tool,
                    t.timestamp_ms - COALESCE(t.duration_ms, 0), t.method, t.host, t.path
             FROM oast_attempts AS a JOIN traffic_exchanges AS t ON t.id = a.traffic_id
             WHERE a.payload_id IN (SELECT value FROM json_each(?1))
             ORDER BY t.id DESC",
        )?;
        let rows = stmt.query_map([serde_json::to_string(ids)?], |row| {
            Ok(OastAttempt {
                payload_id: row.get(0)?,
                traffic_id: row.get(1)?,
                tool: row.get(2)?,
                sent_ms: row.get(3)?,
                method: row.get(4)?,
                host: row.get(5)?,
                path: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// When the payload `id` was last sent, as far as History knows.
    pub fn oast_last_sent_ms(&self, id: &str) -> Result<Option<i64>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT timestamp_ms - COALESCE(duration_ms, 0) FROM traffic_exchanges
                 WHERE id = (SELECT MAX(traffic_id) FROM oast_attempts WHERE payload_id = ?1)",
                [id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Write down a callback and tie it to the payload it names, if that was handed out. Past
    /// [`MAX_OAST_KEPT`] of a payload, or of none, it is only counted.
    pub fn record_oast_callback(&self, cb: &OastCallbackRecord) -> Result<OastWritten, StoreError> {
        // Without a key nothing is taken for a repeat.
        self.record_oast_callback_once(cb, "")
    }

    /// [`Self::record_oast_callback`] for one that may be told twice: with a `seen_key` that
    /// was written before it is a repeat.
    pub fn record_oast_callback_once(
        &self,
        cb: &OastCallbackRecord,
        seen_key: &str,
    ) -> Result<OastWritten, StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn.transaction()?;
        if !seen_key.is_empty()
            && tx
                .prepare_cached("SELECT 1 FROM oast_callbacks WHERE seen_key = ?1")?
                .exists([seen_key])?
        {
            return Ok(OastWritten::Repeat);
        }
        let payload_id = {
            let mut known = self.oast_ids.lock().unwrap_or_else(PoisonError::into_inner);
            known.refresh(&tx)?;
            let mut handed_out = tx.prepare_cached("SELECT 1 FROM oast_payloads WHERE id = ?1")?;
            let texts = [&*cb.token, &*cb.path, &*cb.headers_json, &*cb.body_preview];
            payload_in(&known, texts, &mut handed_out)?.unwrap_or_default()
        };
        // One that only repeats the id must not take the place of one that proves something.
        let caused = !payload_id.is_empty() && is_caused(&payload_id, &cb.token, &cb.path);
        let most = clamp_query_limit(MAX_OAST_KEPT);
        let cleared = cleared_through(&tx)?;
        let kept: i64 = tx
            .prepare_cached(
                "SELECT COUNT(*) FROM (SELECT 1 FROM oast_callbacks
                 WHERE payload_id = ?1 AND caused = ?2 AND id > ?3 LIMIT ?4)",
            )?
            .query_row(params![payload_id, caused, cleared, most], |row| row.get(0))?;
        if kept >= most {
            let last = last_called(&tx, &payload_id)?;
            drop(tx);
            if last.is_none() {
                // A workspace that was salvaged may have lost the row that counts for none.
                conn.execute(
                    "INSERT OR IGNORE INTO oast_payloads (id, created_at_ms) VALUES (?1, 0)",
                    [&payload_id],
                )?;
            }
            let last = last.unwrap_or_default();
            let mut drops = self
                .oast_drops
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let count = drops.entry(payload_id.clone()).or_default();
            let quiet = cb.timestamp_ms.saturating_sub(last.max(count.last_ms));
            let after_quiet = quiet >= TOLD_FOR_MS;
            count.unwritten += 1;
            count.last_ms = count.last_ms.max(cb.timestamp_ms);
            // One that cannot be written is counted here and tried again with the next. What
            // is told of is written: it is not to be told again after a crash.
            let noted = (after_quiet || count.is_due()) && count.write(&conn, &payload_id).is_ok();
            if noted {
                count.is_written();
            }
            return Ok(OastWritten::Dropped { noted, after_quiet });
        }
        let written = tx.execute(
            "INSERT INTO oast_callbacks (token, label, method, path, headers_json, body_preview,
                                         remote_addr, timestamp_ms, payload_id, seen_key, caused)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT DO NOTHING",
            params![
                cb.token,
                cb.label,
                cb.method,
                cb.path,
                cb.headers_json,
                cb.body_preview,
                cb.remote_addr,
                cb.timestamp_ms,
                payload_id,
                seen_key,
                caused,
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(if written > 0 {
            OastWritten::New(id)
        } else {
            OastWritten::Repeat
        })
    }

    /// Write down what was counted and not yet written; whether there was any.
    pub fn write_oast_drops(&self) -> Result<bool, StoreError> {
        self.write_drops(None)
    }

    /// The person cleared the list while it said `seen`, what [`Self::oast_dropped_since_clear`]
    /// gave: that is no news any more, and what was counted after it still is.
    pub fn clear_oast_drops(&self, seen: &HashMap<String, u64>) -> Result<(), StoreError> {
        self.write_drops(Some(seen)).map(drop)
    }

    fn write_drops(&self, cleared: Option<&HashMap<String, u64>>) -> Result<bool, StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut drops = self
            .oast_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let any = drops.values().any(|count| count.unwritten > 0);
        if !any && cleared.is_none() {
            return Ok(false);
        }
        let tx = conn.transaction()?;
        for (id, count) in drops.iter().filter(|(_, count)| count.unwritten > 0) {
            count.write(&tx, id)?;
        }
        for (id, seen) in cleared.into_iter().flatten() {
            tx.prepare_cached(
                "UPDATE oast_payloads
                 SET dropped_cleared = MIN(dropped, dropped_cleared + ?2) WHERE id = ?1",
            )?
            .execute(params![id, i64::try_from(*seen).unwrap_or(i64::MAX)])?;
        }
        tx.commit()?;
        drops.values_mut().for_each(Dropped::is_written);
        Ok(any)
    }

    /// How often each of the payloads `ids` was called.
    pub fn oast_counts(&self, ids: &[&str]) -> Result<HashMap<String, OastCount>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT p.id, COUNT(c.id), p.dropped, MAX(c.timestamp_ms), p.dropped_at_ms,
                    p.dropped_cleared
             FROM oast_payloads AS p LEFT JOIN oast_callbacks AS c ON c.payload_id = p.id
             WHERE p.id IN (SELECT value FROM json_each(?1)) GROUP BY p.id",
        )?;
        let drops = self
            .oast_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let rows = stmt.query_map([serde_json::to_string(ids)?], |row| {
            let id: String = row.get(0)?;
            let here = drops.get(&id);
            let dropped = row.get::<_, i64>(2)? + here.map_or(0, |count| count.unwritten);
            let last_dropped = row
                .get::<_, i64>(4)?
                .max(here.map_or(0, |count| count.last_ms));
            let count = OastCount {
                kept: row.get::<_, i64>(1)?.unsigned_abs(),
                dropped: dropped.unsigned_abs(),
                dropped_since_clear: (dropped - row.get::<_, i64>(5)?).unsigned_abs(),
                last_ms: row
                    .get::<_, Option<i64>>(3)?
                    .max((dropped > 0).then_some(last_dropped)),
            };
            Ok((id, count))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The callback up to which the person cleared the list. It is what the workspace holds,
    /// whether its settings are allowed on this computer or not: it only says which of the
    /// callbacks there are were seen.
    pub fn oast_cleared_through(&self) -> Result<i64, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(cleared_through(&conn)?)
    }

    /// Callbacks that were only counted since the person last cleared the list, by payload.
    pub fn oast_dropped_since_clear(&self) -> Result<HashMap<String, u64>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, dropped - dropped_cleared FROM oast_payloads
             WHERE dropped > dropped_cleared",
        )?;
        let mut since = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?.unsigned_abs(),
                ))
            })?
            .collect::<Result<HashMap<_, _>, _>>()?;
        let drops = self
            .oast_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (id, count) in drops.iter().filter(|(_, count)| count.unwritten > 0) {
            *since.entry(id.clone()).or_default() += count.unwritten.unsigned_abs();
        }
        Ok(since)
    }

    /// Callbacks written after the one with id `after`.
    pub fn count_oast_callbacks(&self, after: i64) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        // `+id`: over the index, which has no bodies in it.
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM oast_callbacks WHERE +id > ?1",
            [after],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or_default())
    }

    pub fn list_oast_callbacks(&self, limit: usize) -> Result<Vec<OastCallbackRecord>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {CALLBACK_COLUMNS} FROM oast_callbacks ORDER BY id DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map([clamp_query_limit(limit)], callback_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest `limit` callbacks written after the one with id `after`, newest first.
    pub fn list_oast_hits(&self, after: i64, limit: usize) -> Result<Vec<OastHit>, StoreError> {
        self.oast_hits(
            "id > ?1 ORDER BY id DESC LIMIT ?2",
            params![after, clamp_query_limit(limit)],
        )
    }

    /// The callback with `id`.
    pub fn oast_hit(&self, id: i64) -> Result<Option<OastHit>, StoreError> {
        Ok(self.oast_hits("id = ?1", [id])?.pop())
    }

    /// The first callback the payload `id` caused. One that only repeats the id in what it says
    /// was not caused by it.
    pub fn first_oast_hit(&self, id: &str) -> Result<Option<OastHit>, StoreError> {
        let first =
            "id = (SELECT MIN(id) FROM oast_callbacks WHERE payload_id = ?1 AND caused = 1)";
        Ok(self.oast_hits(first, [id])?.pop())
    }

    /// Whether a callback to the payload `payload_id`, written before the one with id `before`,
    /// came so near to `at_ms` that the person was told of it then.
    pub fn was_oast_called_near(
        &self,
        payload_id: &str,
        before: i64,
        at_ms: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut near = conn.prepare_cached(
            "SELECT 1 FROM oast_callbacks
             WHERE payload_id = :payload AND caused IN (0, 1)
               AND timestamp_ms > :from AND timestamp_ms < :to AND id < :before",
        )?;
        Ok(near.exists(named_params! {
            ":payload": payload_id,
            ":from": at_ms.saturating_sub(TOLD_FOR_MS),
            ":to": at_ms.saturating_add(TOLD_FOR_MS),
            ":before": before,
        })?)
    }

    fn oast_hits(
        &self,
        which: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<OastHit>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {CALLBACK_COLUMNS}, payload_id FROM oast_callbacks WHERE {which}"
        ))?;
        let rows = stmt.query_map(params, |row| {
            Ok(OastHit {
                callback: callback_of(row)?,
                payload_id: Some(row.get::<_, String>(9)?).filter(|id| !id.is_empty()),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicI64;

    use super::*;
    use crate::store::migrate;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const FIRST: &str = "aaaaaaaaaaaaaaaaaaa1";
    const SECOND: &str = "bbbbbbbbbbbbbbbbbbb2";

    /// A workspace from before the payloads, with these identifiers and callbacks (token, path,
    /// headers, body).
    fn old(
        ids: &[String],
        callbacks: &[[&str; 4]],
    ) -> Result<Connection, Box<dyn std::error::Error>> {
        let mut conn = Connection::open_in_memory()?;
        migrate(&mut conn, |name| name < MIGRATION_0046_NAME)?;
        let ids: Vec<_> = ids
            .iter()
            .map(|id| serde_json::json!({ "identifier": id, "created_at_ms": 7 }))
            .collect();
        conn.execute(
            "INSERT INTO workspace_kv (key, value, updated_at_ms)
             VALUES ('collaborator_identifiers', ?1, 1)",
            [serde_json::to_string(&ids)?],
        )?;
        for callback in callbacks {
            conn.execute(
                "INSERT INTO oast_callbacks (token, method, path, headers_json, body_preview,
                                             timestamp_ms)
                 VALUES (?1, 'GET', ?2, ?3, ?4, 5)",
                callback,
            )?;
        }
        Ok(conn)
    }

    #[test]
    fn old_callbacks_are_tied_to_the_payload_they_name() -> TestResult {
        let upper = format!("/cb/{}", FIRST.to_ascii_uppercase());
        let host = format!(r#"[["Host","x{SECOND}.cb.test"]]"#);
        let body = format!("seen: {FIRST}");
        let near = format!("/cb/{}9", &FIRST[..19]);
        let rows = [
            (["x", &upper, "[]", ""], FIRST, true),
            ([SECOND, "/", "[]", ""], SECOND, true),
            (["x", "/", &host, ""], SECOND, false),
            (["x", "/", "[]", &body], FIRST, false),
            (["x", &near, "[]", ""], "", false),
        ];
        let mut conn = old(
            &[FIRST.to_ascii_uppercase(), SECOND.to_string()],
            &rows.map(|(row, ..)| row),
        )?;
        migrate(&mut conn, |name| name == MIGRATION_0046_NAME)?;
        let tied: Vec<(String, bool)> = conn
            .prepare("SELECT payload_id, caused FROM oast_callbacks ORDER BY id")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<_, _>>()?;
        assert_eq!(tied, rows.map(|(_, id, caused)| (id.to_string(), caused)));
        Ok(())
    }

    #[test]
    fn an_old_callback_that_is_not_utf8_does_not_stop_the_migration() -> TestResult {
        let named = format!("/cb/{FIRST}");
        let mut conn = old(&[FIRST.to_string()], &[["x", &named, "[]", ""]; 2])?;
        conn.execute(
            "UPDATE oast_callbacks SET token = CAST(x'FF41' AS TEXT), body_preview = x'80' WHERE id = 1",
            [],
        )?;
        migrate(&mut conn, |name| name == MIGRATION_0046_NAME)?;
        let tied: i64 = conn.query_row(
            "SELECT COUNT(*) FROM oast_callbacks WHERE payload_id = ?1 AND caused = 1",
            [FIRST],
            |row| row.get(0),
        )?;
        assert_eq!(tied, 2);
        let columns = CALLBACK_COLUMNS;
        let read = conn.query_row(
            &format!("SELECT {columns} FROM oast_callbacks WHERE id = 1"),
            [],
            callback_of,
        )?;
        assert_eq!((&*read.token, &*read.path), ("\u{fffd}A", &*named));
        Ok(())
    }

    /// The workspace does not open before this is done.
    #[test]
    fn tying_old_callbacks_does_not_compare_each_with_every_payload() -> TestResult {
        const ROWS: usize = 2_000;
        const IDS: usize = 500;
        let steps = |ids: usize| -> Result<i64, Box<dyn std::error::Error>> {
            let ids: Vec<String> = (0..ids).map(|n| format!("{n:020}")).collect();
            let mut conn = old(&ids, &[["x", "/none", "[]", ""]; ROWS])?;
            let count = Arc::new(AtomicI64::new(0));
            let counted = Arc::clone(&count);
            conn.progress_handler(
                100,
                Some(move || {
                    counted.fetch_add(100, Ordering::Relaxed);
                    false
                }),
            )?;
            migrate(&mut conn, |name| name == MIGRATION_0046_NAME)?;
            Ok(count.load(Ordering::Relaxed))
        };
        let (few, many) = (steps(1)?, steps(IDS)?);
        let product = i64::try_from(ROWS * IDS)?;
        assert!(many - few < product / 4, "{few} and {many} steps");
        Ok(())
    }
}

//! Callbacks, the payloads handed out to cause them, and the requests that carried each payload.
//!
//! A payload id is random and made here, so a callback that names one was caused by whoever got
//! it. Every request written to History is searched for the ids handed out: who sent a payload,
//! and when, is known however late the callback comes.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{Connection, OptionalExtension, named_params, params};

use super::{
    OastCallbackRecord, StoreError, TrafficRecord, TrafficTool, WorkspaceStore, clamp_query_limit,
};

pub(super) const MIGRATION_0046_NAME: &str = "0046_oast_payloads";
/// The identifiers the Collaborator pane kept in one key-value entry become payloads, and the
/// callbacks that named one are tied to it.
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
UPDATE oast_callbacks SET payload_id = COALESCE((
    SELECT p.id FROM oast_payloads AS p
    WHERE instr(lower(oast_callbacks.token || ' ' || oast_callbacks.path || ' '
                || oast_callbacks.headers_json || ' ' || oast_callbacks.body_preview), p.id) > 0
    LIMIT 1), '');
UPDATE oast_callbacks SET caused = 1
    WHERE payload_id <> '' AND instr(lower(token || ' ' || path), payload_id) > 0;
"#;

/// Callbacks kept of one payload, the first ones since the person last cleared the list: as many
/// that it caused, and as many that only repeat its id. Whoever has a payload can call it
/// without end.
pub const MAX_OAST_KEPT: usize = 200;
/// A payload that is called again and again is told of once in this time.
const TOLD_FOR_MS: i64 = 60 * 60 * 1000;
/// What the person set in Collaborator. Callbacks up to its `cleared_through_id` are cleared
/// from the list, and not deleted.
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

/// When the payload `id` was last called, as far as it is written down.
fn last_called(conn: &Connection, id: &str) -> rusqlite::Result<i64> {
    conn.prepare_cached(
        "SELECT MAX(dropped_at_ms,
             COALESCE((SELECT MAX(timestamp_ms) FROM oast_callbacks
                       WHERE payload_id = ?1 AND caused = 0), 0),
             COALESCE((SELECT MAX(timestamp_ms) FROM oast_callbacks
                       WHERE payload_id = ?1 AND caused = 1), 0))
         FROM oast_payloads WHERE id = ?1",
    )?
    .query_row([id], |row| row.get(0))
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

fn callback_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<OastCallbackRecord> {
    Ok(OastCallbackRecord {
        id: row.get(0)?,
        token: row.get(1)?,
        label: row.get(2)?,
        method: row.get(3)?,
        path: row.get(4)?,
        headers_json: row.get(5)?,
        body_preview: row.get(6)?,
        remote_addr: row.get(7)?,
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

/// Callbacks the workspace did not take since it was opened.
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

    /// Callbacks to this computer that could not be written down since the workspace was opened.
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
                &format!("SELECT {PAYLOAD_COLUMNS} FROM oast_payloads WHERE id = ?1"),
                [id.to_ascii_lowercase()],
                payload_of,
            )
            .optional()?)
    }

    /// The payloads a person asked for, newest first.
    pub fn list_oast_payloads(&self, limit: usize) -> Result<Vec<OastPayload>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {PAYLOAD_COLUMNS} FROM oast_payloads WHERE run = '' ORDER BY seq DESC LIMIT ?1"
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
        conn.execute("DELETE FROM oast_payloads WHERE run = ''", [])?;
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
    /// [`MAX_OAST_KEPT`] of a payload it is only counted.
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
        let payload_id = {
            let mut found = Vec::new();
            let mut known = self.oast_ids.lock().unwrap_or_else(PoisonError::into_inner);
            known.refresh(&tx)?;
            for text in [&cb.token, &cb.path, &cb.headers_json, &cb.body_preview] {
                known.candidates(text, &mut found);
            }
            drop(known);
            let mut handed_out = tx.prepare_cached("SELECT 1 FROM oast_payloads WHERE id = ?1")?;
            let mut payload = String::new();
            for id in found {
                if handed_out.exists([&id])? {
                    payload = id;
                    break;
                }
            }
            payload
        };
        // One that only repeats the id proves nothing, and must not take the place of one that
        // does.
        let caused = !payload_id.is_empty()
            && [&cb.token, &cb.path]
                .iter()
                .any(|text| text.to_ascii_lowercase().contains(&payload_id));
        if !payload_id.is_empty() {
            let repeat = !seen_key.is_empty()
                && tx
                    .prepare_cached("SELECT 1 FROM oast_callbacks WHERE seen_key = ?1")?
                    .exists([seen_key])?;
            if repeat {
                return Ok(OastWritten::Repeat);
            }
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
                let noted =
                    (after_quiet || count.is_due()) && count.write(&conn, &payload_id).is_ok();
                if noted {
                    count.is_written();
                }
                return Ok(OastWritten::Dropped { noted, after_quiet });
            }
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
        self.write_drops(false)
    }

    /// The person cleared the list: what was counted up to now is no news any more.
    pub fn clear_oast_drops(&self) -> Result<(), StoreError> {
        self.write_drops(true).map(drop)
    }

    fn write_drops(&self, clear: bool) -> Result<bool, StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut drops = self
            .oast_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let any = drops.values().any(|count| count.unwritten > 0);
        if !any && !clear {
            return Ok(false);
        }
        let tx = conn.transaction()?;
        for (id, count) in drops.iter().filter(|(_, count)| count.unwritten > 0) {
            count.write(&tx, id)?;
        }
        if clear {
            tx.execute(
                "UPDATE oast_payloads SET dropped_cleared = dropped
                 WHERE dropped > dropped_cleared",
                [],
            )?;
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

    /// Callbacks that were only counted since the person last cleared the list.
    pub fn oast_dropped_since_clear(&self) -> Result<u64, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let written: i64 = conn.query_row(
            "SELECT COALESCE(SUM(dropped - dropped_cleared), 0) FROM oast_payloads
             WHERE dropped > dropped_cleared",
            [],
            |row| row.get(0),
        )?;
        let drops = self
            .oast_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let unwritten: i64 = drops.values().map(|count| count.unwritten).sum();
        Ok((written + unwritten).unsigned_abs())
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

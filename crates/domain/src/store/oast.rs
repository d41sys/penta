//! Callbacks, the payloads handed out to cause them, and the requests that carried each payload.
//!
//! A payload id is random and made here, so a callback that names one was caused by whoever got
//! it. Every request written to History is searched for the ids handed out: who sent a payload,
//! and when, is known however late the callback comes.

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{Connection, OptionalExtension, params};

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
    settled INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_oast_payloads_run ON oast_payloads(run) WHERE run <> '';
CREATE TABLE oast_attempts (
    payload_id TEXT NOT NULL REFERENCES oast_payloads(id) ON DELETE CASCADE,
    traffic_id INTEGER NOT NULL REFERENCES traffic_exchanges(id) ON DELETE CASCADE,
    PRIMARY KEY (payload_id, traffic_id)
) WITHOUT ROWID;
CREATE INDEX idx_oast_attempts_traffic ON oast_attempts(traffic_id);
ALTER TABLE oast_callbacks ADD COLUMN payload_id TEXT NOT NULL DEFAULT '';
ALTER TABLE oast_callbacks ADD COLUMN seen_key TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_oast_callbacks_payload ON oast_callbacks(payload_id) WHERE payload_id <> '';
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
"#;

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

    /// Write down a callback and tie it to the payload it names, if that was handed out.
    pub fn record_oast_callback(&self, cb: &OastCallbackRecord) -> Result<i64, StoreError> {
        // Without a key nothing is taken for a repeat.
        Ok(self.insert_oast_callback(cb, "")?.unwrap_or_default())
    }

    /// [`Self::record_oast_callback`] for one that may be told twice; `None` when `seen_key`
    /// was written before.
    pub fn record_oast_callback_once(
        &self,
        cb: &OastCallbackRecord,
        seen_key: &str,
    ) -> Result<Option<i64>, StoreError> {
        self.insert_oast_callback(cb, seen_key)
    }

    fn insert_oast_callback(
        &self,
        cb: &OastCallbackRecord,
        seen_key: &str,
    ) -> Result<Option<i64>, StoreError> {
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
        let written = tx.execute(
            "INSERT INTO oast_callbacks (token, label, method, path, headers_json, body_preview,
                                         remote_addr, timestamp_ms, payload_id, seen_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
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
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok((written > 0).then_some(id))
    }

    pub fn list_oast_callbacks(&self, limit: usize) -> Result<Vec<OastCallbackRecord>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {CALLBACK_COLUMNS} FROM oast_callbacks ORDER BY id DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map([clamp_query_limit(limit)], callback_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Every callback, newest first: what hits are counted over.
    pub fn all_oast_hits(&self) -> Result<Vec<OastHit>, StoreError> {
        self.oast_hits("1", [])
    }

    /// The callback with `id`.
    pub fn oast_hit(&self, id: i64) -> Result<Option<OastHit>, StoreError> {
        Ok(self.oast_hits("id = ?1", [id])?.pop())
    }

    /// The callbacks to the payload `id`, newest first.
    pub fn oast_hits_of(&self, id: &str) -> Result<Vec<OastHit>, StoreError> {
        self.oast_hits("payload_id = ?1", [id])
    }

    fn oast_hits(
        &self,
        which: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<OastHit>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {CALLBACK_COLUMNS}, payload_id FROM oast_callbacks
             WHERE {which} ORDER BY id DESC"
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
